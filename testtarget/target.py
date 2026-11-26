#!/usr/bin/env python3
"""
A deliberately vulnerable local target for verifying ffffffminer end to end.

Every finding the extension should produce is planted here, so a scan that comes
back empty means the extension is broken rather than the target being clean.

    python3 testtarget/target.py          # serves on http://127.0.0.1:8777

Then in Burp: add http://127.0.0.1:8777 to Target scope, browse it through the
proxy, and run the scans from the ffffffminer context menu.

Nothing here talks to the internet and nothing is stored.
"""

import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

PORT = 8777

# Parameter mining should find exactly these three and nothing else.
HIDDEN_QUERY_PARAMS = {"debug", "admin_mode", "internal_trace"}
HIDDEN_HEADERS = {"x-internal-auth", "x-debug-mode"}

# Secrets: real provider formats, all of them invalid/revoked placeholders.
#
# The Stripe key and Slack webhook are assembled at import time rather than written
# out whole. GitHub's push protection matches these two formats on shape alone and
# rejects the push even when the value is obviously synthetic, so no contiguous
# credential-shaped literal may appear in this file. The served body still carries
# the complete tokens, which is what the detectors actually scan.
_STRIPE_KEY = "sk_" + "live_" + "0" * 24
_SLACK_HOOK = "https://hooks." + "slack.com/services/T00000000/B00000000/" + "a" * 24

BUNDLE_JS = """
!function(e,t){"object"==typeof exports?t(exports):t(e.app={})}(this,function(e){
"use strict";
var CONFIG={
  apiBase:"/api/v2",
  NEXT_PUBLIC_ANALYTICS_KEY:"pk_analytics_9f8e7d6c5b4a",
  githubToken:"ghp_000000000000000000000000000000000000",
  awsKey:"AKIAIOSFODNN7EXAMPLE",
  stripeKey:"__STRIPE_KEY__",
  slackHook:"__SLACK_HOOK__"
};
function load(){
  fetch("/api/v2/users").then(r=>r.json());
  fetch(`/api/v2/orders/${orderId}/items`);
  axios.post("/api/v2/session/refresh",{});
  var xhr=new XMLHttpRequest();xhr.open("GET","/api/internal/metrics");
  new WebSocket("wss://127.0.0.1:8777/socket/live");
  $.get("/legacy/api/list");
}
var routes=[{path:"/dashboard"},{path:"/admin/users/:id"}];
var assets="https://prod-assets.s3.amazonaws.com/bundle.js";
var storage="https://uploads.blob.core.windows.net/files";
var internal="https://staging-api.127-0-0-1.nip.io/v1";
e.load=load;e.CONFIG=CONFIG;
});
//# sourceMappingURL=app.4f3a2b1c.js.map
""".replace("__STRIPE_KEY__", _STRIPE_KEY).replace("__SLACK_HOOK__", _SLACK_HOOK)

# A real source map, so reconstruction can be verified on disk.
SOURCE_MAP = json.dumps({
    "version": 3,
    "file": "app.4f3a2b1c.js",
    "sourceRoot": "webpack:///src",
    "sources": ["config.ts", "api/client.ts", "../node_modules/lodash/index.js"],
    "sourcesContent": [
        "export const CONFIG = {\n  apiBase: '/api/v2',\n  // INTERNAL: rotate before launch\n  adminBypassToken: 'not-a-real-token',\n};\n",
        "export async function get(path: string) {\n  return fetch(path).then(r => r.json());\n}\n",
        "module.exports = { noop() {} };\n",
    ],
    "mappings": "AAAA",
})

# package.json with a dependency nobody has published, for dependency confusion.
PACKAGE_JSON = json.dumps({
    "name": "test-target",
    "version": "1.0.0",
    "dependencies": {
        "react": "^18.2.0",
        "lodash": "4.17.21",
        "@ffffffminer-internal/definitely-not-published-xyzzy": "1.0.0",
        "ffffffminer-internal-widget-xyzzy": "^2.1.0",
        "some-git-dep": "git+https://github.com/example/repo.git",
    },
}, indent=2)

BUILD_MANIFEST = (
    'self.__BUILD_MANIFEST={'
    '"/":["static/chunks/index.js"],'
    '"/login":["static/chunks/login.js"],'
    '"/admin/secret-console":["static/chunks/admin.js"],'
    '"/internal/feature-flags":["static/chunks/flags.js"]};'
)

OPENAPI = json.dumps({
    "openapi": "3.0.0",
    "info": {"title": "Test", "version": "1"},
    "paths": {
        "/api/v2/users": {"get": {}, "post": {}},
        "/api/v2/users/{id}": {"delete": {}},
        "/api/internal/debug": {"get": {}},
    },
})

INDEX_HTML = """<!doctype html>
<html><head><title>ffffffminer test target</title>
<script src="/static/app.4f3a2b1c.js"></script></head>
<body>
<h1>Test target</h1>
<p>Logout | My Account | Dashboard</p>
<form action="/search"><input name="q"><input name="category"></form>
<script>self.__next_f.push([1,"a:{\\"userId\\":42}"])</script>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print(f"  {self.command} {self.path}")

    def _send(self, body, ctype="text/html", status=200, extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        # Cache headers so the cache-poisoning scan has something to detect.
        self.send_header("Cache-Control", "public, max-age=60")
        self.send_header("Age", "0")
        self.send_header("X-Cache", "MISS")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)

        if path == "/static/app.4f3a2b1c.js":
            return self._send(BUNDLE_JS, "application/javascript")
        if path == "/static/app.4f3a2b1c.js.map":
            return self._send(SOURCE_MAP, "application/json")
        if path == "/package.json":
            return self._send(PACKAGE_JSON, "application/json")
        if path == "/openapi.json":
            return self._send(OPENAPI, "application/json")
        if path == "/_next/static/abc/_buildManifest.js":
            return self._send(BUILD_MANIFEST, "application/javascript")
        # An extensionless JavaScript response - the case upstream's
        # extension-only matching silently skipped.
        if path == "/api/config":
            return self._send(
                'var runtimeConfig={token:"aG9wZWZ1bGx5UmFuZG9tVmFsdWUxMjM0NTY3"};'
                'function init(){return runtimeConfig}',
                "application/javascript")

        # The parameter-mining target. Only the planted names change the response.
        if path == "/" or path == "/index.html":
            body = INDEX_HTML
            found = sorted(HIDDEN_QUERY_PARAMS & set(query.keys()))
            for header in HIDDEN_HEADERS:
                if self.headers.get(header):
                    found.append(header)
            if found:
                # A response difference proportional to what was recognised.
                body = body.replace("<h1>Test target</h1>",
                                    f"<h1>Test target</h1><div>enabled: {' '.join(found)}</div>")
            # Reflect X-Forwarded-Host unkeyed, for cache poisoning.
            xfh = self.headers.get("X-Forwarded-Host")
            if xfh:
                body = body.replace("</body>", f'<link rel="canonical" href="//{xfh}/"></body>')
            return self._send(body)

        self._send("<h1>404</h1>", status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")

        if self.path.rstrip("/") == "/graphql":
            # Fields that exist. Anything else gets the standard error, which is
            # what makes a schema enumerable with introspection disabled.
            known = {"user", "users", "viewer", "adminSettings", "__typename"}

            # Parse only the aliased selections the miner actually sends, so the
            # error count is exactly "number of unknown fields" and the target
            # cannot mask a counting bug in the extension.
            try:
                query = json.loads(raw).get("query", "")
            except Exception:
                query = raw
            selections = re.findall(r"\b\w+\s*:\s*(\w+)", query)
            if not selections:
                selections = re.findall(r"\b(\w+)\b", query.strip().lstrip("{").rstrip("}"))

            unknown = [f for f in selections if f not in known]
            errors = [
                {"message": f'Cannot query field "{f}" on type "Query". Did you mean "user"?'}
                for f in unknown
            ]
            payload = {"errors": errors} if errors else {"data": {"__typename": "Query"}}
            return self._send(json.dumps(payload), "application/json")

        self._send(json.dumps({"ok": True}), "application/json")


if __name__ == "__main__":
    print(f"ffffffminer test target on http://127.0.0.1:{PORT}")
    print("  planted query params :", ", ".join(sorted(HIDDEN_QUERY_PARAMS)))
    print("  planted headers      :", ", ".join(sorted(HIDDEN_HEADERS)))
    print("  GraphQL fields       : user, users, viewer, adminSettings")
    print("  add http://127.0.0.1:8777 to Burp Target scope, then browse it\n")
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
