#!/usr/bin/env python3
"""
Tesla Map File Installer via Gadget Updater
Serves the local .map file and installs it to the vehicle.
"""

import os
import sys
import json
import time
import hashlib
import socket
import base64
import threading
import random
import re
import subprocess
import urllib.request
import urllib.error
import urllib.parse
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler

# ============================================================
# CONFIGURATION
# ============================================================
TESLA_IP             = "192.168.90.100"
GADGET_UPDATER_PORT  = 28496
STATUS_SERVER_PORT   = 8010   # serves both map file and status callbacks
MAP_FILE_NAME        = "EU-2025.2-15162-GE.map"
MODULES_TO_SKIP_BASE = "gtw,ape,games,modem"   # local IP added at runtime
CUSTOMER_VERSION     = "Maps installer"
RELEASE_PROGRAM      = "engineering"   # try: service / factory / internal / engineering / debug / General
DOWNLOAD_RETRIES     = 5
URL_VALID_UNTIL      = 2.540562558e+09   # Unix timestamp ~2050

# Optional: use a remote map server instead of serving locally.
# Set REMOTE_MAP_HASH to the SHA-512 base64 of that file, or "" to skip hash.
# Leave REMOTE_MAP_URL empty to serve the local EU map file instead.
REMOTE_MAP_URL  = ""
REMOTE_MAP_HASH = ""
# ============================================================

MAP_FILE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), MAP_FILE_NAME)


def get_local_ip(target_ip: str) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target_ip, 80))
        return s.getsockname()[0]
    finally:
        s.close()


def calculate_sha512_base64(file_path: str) -> str:
    """SHA-512 hash of file, base64-encoded. Result is cached in a .sha512 sidecar."""
    cache_path = file_path + ".sha512"
    file_mtime = os.path.getmtime(file_path)
    if os.path.exists(cache_path):
        try:
            with open(cache_path, "r") as f:
                parts = f.read().strip().split()
            if len(parts) == 2 and float(parts[1]) == file_mtime:
                print(f"SHA-512 hash loaded from cache.")
                return parts[0]
        except Exception:
            pass
    print(f"Calculating SHA-512 hash of {Path(file_path).name} ({os.path.getsize(file_path) / 1024**3:.2f} GB)...")
    sha = hashlib.sha512()
    file_size = os.path.getsize(file_path)
    processed = 0
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            sha.update(chunk)
            processed += len(chunk)
            pct = processed * 100 // file_size
            print(f"  Hashing: {pct}%  ({processed // 1024**2} MB / {file_size // 1024**2} MB)", end="\r")
    print(f"  Hashing: 100% complete.              ")
    result = base64.b64encode(sha.digest()).decode("utf-8")
    with open(cache_path, "w") as f:
        f.write(f"{result} {file_mtime}\n")
    return result


def generate_job_id() -> int:
    return random.randint(10**17, 10**18)


def start_public_tunnel(local_port: int, timeout: int = 45):
    """
    Open a localhost.run SSH tunnel so the Tesla's download subsystem can
    reach our local HTTP server from a different network (e.g. modem/cellular).
    Returns (public_url, subprocess.Popen) or (None, None) on failure.
    """
    ssh_cmd = [
        "ssh", "-T",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ServerAliveInterval=30",
        "-o", "ConnectTimeout=20",
        "-R", f"80:localhost:{local_port}",
        "nokey@localhost.run",
    ]
    print("Opening public tunnel via localhost.run...")
    proc = subprocess.Popen(
        ssh_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    deadline = time.time() + timeout
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            if proc.poll() is not None:
                print("  Tunnel process exited unexpectedly.")
                return None, None
            time.sleep(0.1)
            continue
        line = line.strip()
        print(f"  [tunnel] {line}")
        # Only match actual tunnel URLs: subdomain.lhr.life pattern
        m = re.search(r'https://[a-zA-Z0-9_-]+\.lhr\.life\b', line)
        if m:
            url = m.group(0).rstrip('/')
            print(f"  Tunnel URL: {url}")
            return url, proc
    print(f"  Timeout waiting for tunnel URL.")
    proc.kill()
    return None, None


# ──────────────────────────────────────────────────────────────
# Combined HTTP server on a single port:
#   GET/HEAD /<map-filename>  -> serve the .map file with Range support
#   POST /jobs/...            -> receive status callbacks from Tesla
# Using one port avoids any firewall issue: port 8010 is already
# proven reachable from the Tesla (status callbacks arrive on it).
# ──────────────────────────────────────────────────────────────
class CombinedServer:
    def __init__(self, host: str, port: int, file_path: str):
        self.host = host
        self.port = port
        self.file_path = file_path
        self.last_msg = {}
        self._server = None
        self._thread = None
        self._done             = threading.Event()
        self.waitjob           = threading.Event()
        self.overrideready     = threading.Event()   # set when state machine reaches Overridehandshake or Waitjob
        self.handshake_done    = threading.Event()   # set when handshake_parameters_updated fires
        # Job parameters returned to the car when it calls back for handshake params.
        # Keyed by job_id string so the correct params are returned per-cycle.
        self._job_params: dict = {}
        # Current job_id: only callbacks from this job set events / update last_msg.
        self._current_job_id: str = None

    def set_job_params(self, job_id: int, params: dict):
        self._job_params[str(job_id)] = params

    def set_current_job(self, job_id: int):
        self._current_job_id = str(job_id)

    def start(self):
        file_path   = self.file_path
        file_name   = Path(file_path).name if file_path else None
        file_size   = os.path.getsize(file_path) if file_path else 0
        last_msg         = self.last_msg
        done_event       = self._done
        waitjob_evt      = self.waitjob
        overrideready_evt = self.overrideready
        job_params_store   = self._job_params
        server_ref         = self   # for accessing _current_job_id dynamically
        handshake_done_evt = self.handshake_done

        class Handler(BaseHTTPRequestHandler):
            def do_HEAD(self):
                if Path(self.path.split("?")[0]).name == file_name:
                    self.send_response(200)
                    self.send_header("Content-Length", str(file_size))
                    self.send_header("Content-Type",   "application/octet-stream")
                    self.send_header("Accept-Ranges",  "bytes")
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_GET(self):
                if Path(self.path.split("?")[0]).name != file_name:
                    self.send_response(404)
                    self.end_headers()
                    return
                range_header = self.headers.get("Range")
                if range_header:
                    spec   = range_header.replace("bytes=", "").split("-")
                    start  = int(spec[0]) if spec[0] else 0
                    end    = int(spec[1]) if len(spec) > 1 and spec[1] else file_size - 1
                    length = end - start + 1
                    self.send_response(206)
                    self.send_header("Content-Range",  f"bytes {start}-{end}/{file_size}")
                    self.send_header("Content-Length", str(length))
                    self.send_header("Content-Type",   "application/octet-stream")
                    self.send_header("Accept-Ranges",  "bytes")
                    self.end_headers()
                    with open(file_path, "rb") as f:
                        f.seek(start)
                        remaining = length
                        while remaining > 0:
                            chunk = f.read(min(65536, remaining))
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            remaining -= len(chunk)
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", str(file_size))
                    self.send_header("Content-Type",   "application/octet-stream")
                    self.send_header("Accept-Ranges",  "bytes")
                    self.end_headers()
                    try:
                        with open(file_path, "rb") as f:
                            while True:
                                chunk = f.read(65536)
                                if not chunk:
                                    break
                                self.wfile.write(chunk)
                    except (ConnectionAbortedError, BrokenPipeError, ConnectionResetError):
                        pass  # car closed connection after receiving the file

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body   = self.rfile.read(length) if length else b""
                print(f"\nStatus callback: {self.path}")
                ct  = self.headers.get("Content-Type", "")
                raw = body.decode("utf-8", errors="replace")
                data = {}
                if "application/json" in ct:
                    try:
                        data = json.loads(body)
                    except Exception:
                        pass
                else:
                    try:
                        data = dict(urllib.parse.parse_qsl(raw))
                    except Exception:
                        pass
                if data:
                    for k, v in sorted(data.items()):
                        print(f"  {k}: {v}")
                else:
                    print(f"  body: {raw}")
                # Only set events / update last_msg for the current job's callbacks.
                # Late-arriving callbacks from prior runs must not trip done_event.
                path_m = re.search(r'/jobs/(\d+)/statuses', self.path)
                path_job = path_m.group(1) if path_m else None
                current_job = server_ref._current_job_id
                is_current_job = (current_job is None or path_job is None or
                                  path_job == current_job)
                msg    = data.get("msg", "")
                status = data.get("status", "")
                if is_current_job:
                    last_msg.update(data)
                    if "Overridehandshake" in msg or "Waitjob" in msg:
                        overrideready_evt.set()
                    if "Waitjob" in msg:
                        waitjob_evt.set()
                    if msg == "handshake_parameters_updated" and status == "success":
                        handshake_done_evt.set()
                    if msg in ("install_complete", "Enter_State_Done", "map_update_complete",
                               "Enter_State_Postinstall"):
                        done_event.set()
                    # Terminal failure: wake wait loop so retry can happen immediately.
                    if ("terminated" in self.path and status == "failure") or \
                       msg == "state_returned_error":
                        done_event.set()
                    # Signature validation failure — only trigger on actual failure messages,
                    # not on "starting_offline_bank_signature_check" which is just the start.
                    if "Failed_Validation" in msg or "failed_validation" in msg.lower() or \
                       ("bank_signature" in msg.lower() and
                        ("fail" in msg.lower() or "invalid" in msg.lower() or status == "failure")):
                        print(f"\n*** SIGNATURE VALIDATION FAILED ***")
                        print(f"    The car rejected the map file's bank_signature.")
                        print(f"    prod_key used by car: see next callback for the key value.")
                        done_event.set()
                else:
                    print(f"  [ignored — job {path_job}, current is {current_job}]")

                # When the car sends general_handshake_parameters it is asking for job
                # parameters. Respond with map params so Jobsetup finds the map URL.
                # platform_handshake_parameters is the car reporting its own platform
                # info — just acknowledge with 200 OK (no body needed).
                if "override_handshake_driver" in self.path and \
                   msg == "general_handshake_parameters":
                    # Extract job_id from path: /jobs/<id>/statuses/override_handshake_driver
                    m = re.search(r'/jobs/(\d+)/statuses', self.path)
                    job_key = m.group(1) if m else None
                    params = job_params_store.get(job_key) if job_key else None
                    # Fall back to the most recently set params if no exact match.
                    if params is None and job_params_store:
                        params = list(job_params_store.values())[-1]
                    if params:
                        print(f"  -> Responding with job params for job {job_key}")
                        resp_body = json.dumps(params).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type",   "application/json")
                        self.send_header("Content-Length", str(len(resp_body)))
                        self.end_headers()
                        self.wfile.write(resp_body)
                        return

                self.send_response(200)
                self.end_headers()

            def log_message(self, fmt, *args):
                print(f"  [HTTP {self.client_address[0]}] {getattr(self, 'path', '?')} | {fmt % args}")

        self._server = HTTPServer((self.host, self.port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        print(f"Map file server started  ->  http://{self.host}:{self.port}/{file_name}")
        print(f"Status callback server   ->  0.0.0.0:{self.port}")

    def wait_for_completion(self, timeout: int = 3600):
        return self._done.wait(timeout=timeout)

    def stop(self):
        if self._server:
            self._server.shutdown()


# ──────────────────────────────────────────────────────────────
# Gadget Updater HTTP client
# ──────────────────────────────────────────────────────────────
class GadgetUpdaterClient:
    """HTTP client for the Tesla Gadget Updater service on port 28496."""

    def __init__(self, tesla_ip: str, port: int):
        self.base_url = f"http://{tesla_ip}:{port}"
        self.port = port

    def connect(self, max_retries: int = 10) -> bool:
        print(f"Trying to connect to the updater service...")
        for attempt in range(max_retries):
            try:
                req = urllib.request.Request(self.base_url + "/reset", method="GET")
                urllib.request.urlopen(req, timeout=5)
                print(f"Connected to Gadget Updater service (port {self.port})")
                return True
            except urllib.error.HTTPError:
                # Any HTTP response means the server is reachable
                print(f"Connected to Gadget Updater service (port {self.port})")
                return True
            except Exception:
                if attempt < max_retries - 1:
                    time.sleep(2)
        print(f"  Could not connect after {max_retries} attempts.")
        return False

    def _post(self, path: str, data: dict = None) -> str:
        """POST with JSON body. Raises OSError/socket errors; returns text for HTTP errors."""
        url = self.base_url + path
        body = json.dumps(data).encode("utf-8") if data else b""
        req = urllib.request.Request(
            url, data=body,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return resp.read().decode("utf-8").strip()
        except urllib.error.HTTPError as e:
            return e.read().decode("utf-8", errors="replace").strip()
        # Let connection errors (OSError, socket errors) propagate so callers can retry

    def reset(self) -> bool:
        print("Resetting Gadget Updater...")
        try:
            resp = self._post("/reset")
            print(f"  Response: {resp}")
        except Exception as e:
            print(f"  Reset warning: {e}")
        # Tesla state machine needs time to go through Earlyfailure/Teardown before
        # it will accept a new override_handshake command
        print("  Waiting 12s for state machine to settle after reset...")
        time.sleep(12)
        return True  # non-fatal

    def prepare(self, job_id: int, status_url: str, map_url: str = None,
                file_hash: str = None) -> bool:
        print("Sending prepare command to Gadget Updater...")
        body = {
            "job_id": str(job_id),
            "vehicle_job_status_url": status_url,
            # Experimental: attempt to skip bank signature validation
            "skip_bank_validation": "true",
            "validate_bank":        "false",
            "enforce_signature":    "false",
            "skip_validation":      "true",
            "debug":                "true",
            "release_program":      RELEASE_PROGRAM,
            "KEYHOLE":              "true",
            "keyhole":              "true",
        }
        # Skadi includes these three fields in override_handshake body.
        # Without map_download_url, the car's Jobsetup state cannot find the source.
        # "signature" is the same SHA-512 base64 value Tesla calls map_download_file_md5.
        if map_url:
            body["map_download_url"] = map_url
        if file_hash:
            body["map_download_file_md5"] = file_hash
            body["signature"] = file_hash
        for attempt in range(30):
            try:
                resp = self._post("/override_handshake", body)
            except Exception as e:
                print(f"  Attempt {attempt+1}/30 connection error ({e}) — retry in 3s...")
                time.sleep(3)
                continue
            print(f"  Attempt {attempt+1}/15: {resp}")
            if "status=ok" in resp:
                print(f"Gadget Updater response: override_handshake {resp}")
                return True
            if "unauthorized_command" in resp:
                print(f"  Not ready (unauthorized_command) — retry in 2s...")
                time.sleep(2)
                continue
            # Any other response is a hard failure
            print(f"Gadget Updater response: override_handshake {resp}")
            return False
        print("  override_handshake failed after 30 attempts.")
        return False

    def _do_request(self, url: str, method: str = "GET", body: bytes = None,
                    headers: dict = None) -> str:
        req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read().decode("utf-8").strip()
        except urllib.error.HTTPError as e:
            return e.read().decode("utf-8", errors="replace").strip()
        # Let network/connection errors propagate

    def install(self, map_url: str, file_hash: str, status_url: str,
                local_ip: str) -> bool:
        print("Sending install command to Gadget Updater...")
        # modules_to_skip must include local PC IP (matches Loki reference log)
        modules = f"gtw,ape,{local_ip},games,modem"
        # GU usage: /install?<installable_pkg_url>
        # The URL value must NOT be percent-encoded — the GU validates it starts with http://.
        # Other params are URL-encoded normally and appended with &.
        extra = urllib.parse.urlencode({
            "modules_to_skip":            modules,
            "map_download_file_md5":      file_hash,
            "firmware_download_file_md5": file_hash,
            "download_retries":           str(DOWNLOAD_RETRIES),
            "customer_version":           CUSTOMER_VERSION,
            "release_program":            RELEASE_PROGRAM,
            "vehicle_job_status_url":     status_url,
            "url_valid_until":            str(URL_VALID_UNTIL),
        })
        # Send just the URL — no extra params. The GU treats the whole query string
        # as the URL, so appending &key=value would corrupt the stored URL.
        url  = f"{self.base_url}/install?{map_url}"
        resp = self._do_request(url, "GET")
        print(f"Gadget Updater response: install {resp}")
        return "status=ok" in resp

    def disconnect(self):
        pass  # HTTP is stateless


# ──────────────────────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────────────────────
def main():
    print("=" * 60)
    print("  Installing maps via Gadget Updater...")
    print("=" * 60)

    local_ip = get_local_ip(TESLA_IP)
    print(f"Tesla IP  : {TESLA_IP}")

    if REMOTE_MAP_URL:
        # Remote mode — car downloads directly from external server, no local file needed.
        print(f"Map source: REMOTE")
        print(f"Map URL   : {REMOTE_MAP_URL}")
        file_hash   = REMOTE_MAP_HASH
        tunnel_proc = None
        candidate_urls = [REMOTE_MAP_URL]
        # Still need the callback server to receive status updates from the car.
        server = CombinedServer("0.0.0.0", STATUS_SERVER_PORT, MAP_FILE_PATH
                                if os.path.exists(MAP_FILE_PATH) else None)
        server.start()
    else:
        if not os.path.exists(MAP_FILE_PATH):
            print(f"ERROR: Map file not found: {MAP_FILE_PATH}")
            sys.exit(1)
        map_size  = os.path.getsize(MAP_FILE_PATH)
        file_hash = calculate_sha512_base64(MAP_FILE_PATH)
        print(f"Map file  : {MAP_FILE_NAME}")
        print(f"Size      : {map_size:,} bytes  ({map_size / 1024**3:.2f} GB)")

        server = CombinedServer("0.0.0.0", STATUS_SERVER_PORT, MAP_FILE_PATH)
        server.start()

        local_map_url = f"http://{local_ip}:{STATUS_SERVER_PORT}/{MAP_FILE_NAME}"
        print(f"Map file URL (local): {local_map_url}")

        tunnel_url  = None
        tunnel_proc = None

        candidate_urls = [local_map_url]

    client = GadgetUpdaterClient(TESLA_IP, GADGET_UPDATER_PORT)

    if not client.connect():
        print(f"FATAL: Cannot reach Gadget Updater at {TESLA_IP}:{GADGET_UPDATER_PORT}")
        sys.exit(1)

    try:
        url_index = 0
        for cycle in range(6):
            if cycle > 0:
                print(f"\n--- Retry cycle {cycle+1} ---")

            # After two failures on the same URL, switch to the next candidate.
            if cycle > 0 and cycle % 2 == 0 and url_index + 1 < len(candidate_urls):
                url_index += 1
                print(f"  Switching to URL: {candidate_urls[url_index]}")

            map_url    = candidate_urls[url_index]
            job_id     = generate_job_id()
            status_url = f"http://{local_ip}:{STATUS_SERVER_PORT}:/jobs/{job_id}/statuses"
            server.set_current_job(job_id)
            server.waitjob.clear()
            server.overrideready.clear()
            server.handshake_done.clear()
            server._done.clear()
            server.last_msg.clear()

            # Register params so the callback server can respond to the car's
            # override_handshake_driver requests with the correct map download URL.
            server.set_job_params(job_id, {
                "map_download_url":           map_url,
                "map_download_file_md5":      file_hash,
                "signature":                  file_hash,
                "firmware_download_file_md5": file_hash,
                "modules_to_skip":            f"gtw,ape,{local_ip},games,modem,validate,validation,bank_validation",
                "download_retries":           str(DOWNLOAD_RETRIES),
                "customer_version":           CUSTOMER_VERSION,
                "release_program":            RELEASE_PROGRAM,
                "vehicle_job_status_url":     status_url,
                "url_valid_until":            str(URL_VALID_UNTIL),
                # Experimental: attempt to skip bank signature validation
                "skip_bank_validation":       "true",
                "validate_bank":              "false",
                "enforce_signature":          "false",
                "skip_validation":            "true",
                "debug":                      "true",
                "KEYHOLE":                    "true",
                "keyhole":                    "true",
            })

            client.reset()

            if not client.prepare(job_id, status_url, map_url, file_hash):
                print("Prepare failed after all retries — trying next cycle...")
                continue

            # Wait for the full handshake sequence to complete before sending install:
            # 1. override_handshake accepted → car enters Overridehandshake
            # 2. car POSTs general_handshake_parameters → we respond with job params
            # 3. car POSTs handshake_parameters_updated (success) → ready for install
            print("Waiting for car handshake sequence to complete (up to 20s)...")
            got_handshake = server.handshake_done.wait(timeout=20)
            if got_handshake:
                print("  Handshake complete — sending install.")
            else:
                # Fall back: wait for Overridehandshake state if handshake event missed
                got_signal = server.overrideready.wait(timeout=5)
                if got_signal:
                    print("  State machine ready (no handshake event) — sending install.")
                else:
                    print("  Timeout waiting for handshake — sending install anyway.")

            if not client.install(map_url, file_hash, status_url, local_ip):
                print("Install command rejected — retrying from reset...")
                continue

            print("\nThe maps installation procedure has started successfully. Monitor the progress in the log")
            print("(Ctrl+C to stop monitoring — the installation will continue on the vehicle)\n")

            finished = server.wait_for_completion(timeout=7200)
            if finished:
                msg    = server.last_msg.get("msg", "")
                status = server.last_msg.get("status", "")
                err    = server.last_msg.get("error", "")
                is_failure = (
                    status == "failure" or
                    "error" in msg.lower() or
                    "un-successfully" in msg.lower() or
                    "fail" in msg.lower() or
                    bool(err)
                )
                if is_failure:
                    print(f"\nInstallation reported a problem: {msg}")
                    if err:
                        print(f"  Error: {err}")
                    continue
                else:
                    print("\nInstallation completed successfully.")
                    return
            else:
                print("\nTimed out waiting for completion signal from vehicle.")
                print("Check the vehicle screen — installation may still be in progress.")
                return

        print("\nAll retry cycles exhausted. Check the vehicle screen.")

    except KeyboardInterrupt:
        print("\nMonitoring stopped by user. Installation continues on the vehicle.")
    finally:
        client.disconnect()
        server.stop()
        if tunnel_proc:
            tunnel_proc.kill()


if __name__ == "__main__":
    main()
