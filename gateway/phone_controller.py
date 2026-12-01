#!/usr/bin/env python3
"""Private VPN controller ingress. Same MCP dispatcher; separate scoped token."""
import argparse
import hmac
import http.client
import ipaddress
import json
import re
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tunnel_stdio import read_token

VERSION = "2026-07-28"
MAX_REQUEST = 65536
MAX_RESULT = 524288
TOOLS = {
    "list_projects", "request_permission", "user_command", "user_command_result",
    "admin_command", "admin_command_result", "elevated_user_command",
    "elevated_user_command_result", "terminal_open", "terminal_list",
    "terminal_run", "terminal_read", "terminal_close",
}
HOST = re.compile(r"[a-f0-9]{32}")
TAILNET = ipaddress.IPv4Network("100.64.0.0/10")

def valid_vpn_pair(bind, phone):
    # Tailscale uses RFC 6598 shared addresses (not classified as private by ipaddress).
    if bind == phone or any(a.is_loopback or a.is_unspecified or a.is_multicast or a.is_link_local or a.is_reserved for a in (bind, phone)):
        return False
    if bind in TAILNET or phone in TAILNET:
        return bind in TAILNET and phone in TAILNET
    return any(bind in net and phone in net for net in map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))



def authorize(req, hosts):
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or req.get("method") != "tools/call":
        raise ValueError("unsupported request")
    if not isinstance(req.get("id"), str) or not 1 <= len(req["id"]) <= 100:
        raise ValueError("invalid request id")
    params = req.get("params")
    if not isinstance(params, dict):
        raise ValueError("invalid parameters")
    name = params.get("name")
    args = params.get("arguments")
    if not isinstance(name, str) or name not in TOOLS or not isinstance(args, dict):
        raise PermissionError("tool not enabled for this controller")
    if name == "list_projects":
        if args:
            raise ValueError("unexpected arguments")
    elif not isinstance(args.get("host_id"), str) or args["host_id"] not in hosts or args.get("workspace_id") != "default":
        raise PermissionError("host not enabled for this controller")
    return name, {
        "jsonrpc": "2.0", "id": req["id"], "method": "tools/call",
        "params": {"name": name, "arguments": args, "_meta": {
            "io.modelcontextprotocol/protocolVersion": VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
        }},
    }


def filter_projects(response, hosts):
    if not isinstance(response, dict):
        raise ValueError("invalid response")
    result = response.get("result")
    if not isinstance(result, dict):
        return response
    structured = result.get("structuredContent")
    if not isinstance(structured, dict) or not isinstance(structured.get("projects"), list):
        # Do not pass an unexpected result through: it may contain other host data.
        raise ValueError("unexpected project response")
    visible = {"projects": [
        item for item in structured["projects"]
        if isinstance(item, dict) and isinstance(item.get("host_id"), str) and item["host_id"] in hosts
    ]}
    result["structuredContent"] = visible
    result["content"] = [{"type": "text", "text": json.dumps(visible, separators=(",", ":"))}]
    return response


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, address, handler, context):
        self.tls = context
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(address, handler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(12)
            try:
                request = self.tls.wrap_socket(request, server_side=True)
            except (OSError, ssl.SSLError):
                request.close()
                return
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        # Never log bearer credentials, command strings or terminal output.
        pass

    def reply(self, status, value=None):
        data = b"" if value is None else json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        if data:
            self.wfile.write(data)
        self.close_connection = True

    def do_POST(self):
        self.close_connection = True
        cfg = self.server.cfg
        if self.client_address[0] != cfg.phone_ip:
            self.reply(403)
            return
        auth = self.headers.get_all("Authorization", [])
        if len(auth) != 1 or not hmac.compare_digest(auth[0].encode(), ("Bearer " + cfg.phone_token).encode()):
            self.reply(401)
            return
        if self.path != "/mcp" or self.headers.get("Host") != cfg.authority:
            self.reply(403)
            return
        if self.headers.get("Origin") is not None or self.headers.get("Transfer-Encoding") is not None:
            self.reply(400)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,6}", lengths[0]):
            self.reply(400)
            return
        length = int(lengths[0])
        if not 1 <= length <= MAX_REQUEST:
            self.reply(413)
            return
        if self.headers.get_content_type() != "application/json":
            self.reply(415)
            return
        try:
            name, req = authorize(json.loads(self.rfile.read(length)), cfg.hosts)
        except PermissionError:
            self.reply(403)
            return
        except (ValueError, UnicodeError, RecursionError):
            self.reply(400)
            return
        conn = http.client.HTTPSConnection("127.0.0.1", cfg.upstream_port, timeout=112, context=cfg.upstream_tls)
        try:
            headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                       "Authorization": "Bearer " + cfg.upstream_token,
                       "MCP-Protocol-Version": VERSION, "MCP-Method": "tools/call", "MCP-Name": name}
            conn.request("POST", "/mcp", json.dumps(req, separators=(",", ":")).encode(), headers)
            res = conn.getresponse()
            raw = res.read(MAX_RESULT + 1)
            if len(raw) > MAX_RESULT or not raw:
                self.reply(502)
                return
            result = json.loads(raw)
            if not isinstance(result, dict) or result.get("id") != req["id"] or result.get("jsonrpc") != "2.0":
                raise ValueError("invalid gateway response")
            if name == "list_projects" and res.status == 200:
                result = filter_projects(result, cfg.hosts)
            print("controller tool=" + name + " status=" + str(res.status), flush=True)
            self.reply(res.status, result)
        except (OSError, ValueError, http.client.HTTPException, RecursionError):
            self.reply(502)
        finally:
            conn.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bind", required=True, help="Explicit private VPN interface IPv4 address")
    p.add_argument("--phone-ip", required=True, help="Assigned phone VPN peer IPv4")
    p.add_argument("--port", type=int, default=19877)
    p.add_argument("--authority", required=True, help="Phone-facing certificate hostname and port")
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--ca", required=True, help="Existing upstream gateway CA")
    p.add_argument("--phone-token-file", type=Path, required=True)
    p.add_argument("--upstream-token-file", type=Path, required=True)
    p.add_argument("--upstream-port", type=int, default=19875)
    p.add_argument("--host", action="append", required=True, help="Allowed paired host ID; repeat as needed")
    cfg = p.parse_args()
    bind, phone = ipaddress.IPv4Address(cfg.bind), ipaddress.IPv4Address(cfg.phone_ip)
    if not valid_vpn_pair(bind, phone):
        p.error("distinct addresses in the same private VPN address family required")
    if not 1 <= cfg.port <= 65535 or not 1 <= cfg.upstream_port <= 65535 or not all(HOST.fullmatch(h) for h in cfg.host):
        p.error("invalid port or host ID")
    cfg.hosts = frozenset(cfg.host)
    cfg.phone_token = read_token(cfg.phone_token_file)
    cfg.upstream_token = read_token(cfg.upstream_token_file)
    if hmac.compare_digest(cfg.phone_token, cfg.upstream_token):
        p.error("controller token must differ from upstream token")
    cfg.upstream_tls = ssl.create_default_context(cafile=cfg.ca)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(cfg.cert, cfg.key)
    with Server((cfg.bind, cfg.port), Handler, tls) as server:
        server.cfg = cfg
        server.serve_forever()


if __name__ == "__main__":
    main()
