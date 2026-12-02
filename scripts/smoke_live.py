"""Live smoke test of the gateway binary with real Keycloak tokens.

Needs port-forwards (PostgreSQL 55432, Keycloak 8180, write-once store 57070) and the
gateway listening on 127.0.0.1:18080 (agents) and 127.0.0.1:18081 (UI API).
See README.md, "Run locally".
"""
import base64, hashlib, html, http.cookiejar, json, os, re, sys, urllib.parse, urllib.request

KC = "http://localhost:8180/realms/poc/protocol/openid-connect"
AGENT = "http://localhost:18080/mcp/devices"
UI = "http://localhost:18081"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
class LocalhostPolicy(http.cookiejar.DefaultCookiePolicy):
    def return_ok_secure(self, cookie, request): return True

def b64url(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def login(user, pw, client):
    jar = http.cookiejar.CookieJar(policy=LocalhostPolicy())
    br = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)
    v = b64url(os.urandom(32)); ch = b64url(hashlib.sha256(v.encode()).digest())
    redirect = "http://localhost:8080/callback"
    page = br.open(KC + "/auth?" + urllib.parse.urlencode({"client_id": client, "response_type": "code", "scope": "openid",
        "redirect_uri": redirect, "state": "s", "code_challenge": ch, "code_challenge_method": "S256"})).read().decode()
    action = html.unescape(re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page).group(1))
    try:
        br.open(action, data=urllib.parse.urlencode({"username": user, "password": pw}).encode()); sys.exit("no redirect")
    except urllib.error.HTTPError as e:
        loc = e.headers["Location"]
    code = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0]
    return req("POST", KC + "/token", form={"grant_type": "authorization_code", "client_id": client, "code": code,
        "redirect_uri": redirect, "code_verifier": v})[1]["access_token"]

def req(method, url, form=None, body=None, token=None, basic=None):
    data, headers = None, {}
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
    if body is not None:
        data = json.dumps(body).encode(); headers["Content-Type"] = "application/json"
    if token: headers["Authorization"] = "Bearer " + token
    if basic: headers["Authorization"] = "Basic " + base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
    r = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(r) as resp:
            raw = resp.read(); return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw.decode()[:200]

def exchange(chat_token):
    return req("POST", KC + "/token", form={"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": chat_token, "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "requested_token_type": "urn:ietf:params:oauth:token-type:access_token", "audience": "mcp-gateway"},
        basic=("agent-backend", "agent-backend-dev-secret"))[1]["access_token"]

def rpc(token, method, params=None):
    return req("POST", AGENT, body={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}, token=token)

results = []
def check(name, ok, detail=""):
    results.append(ok); print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if not ok and detail else ""))

rick_ui = login("rick", "rick-dev", "gateway-ui")
uma_ui = login("uma", "uma-dev", "gateway-ui")
alice_ui = login("alice", "alice-dev", "gateway-ui")
alice_agent = exchange(login("alice", "alice-dev", "chat-ui"))

schema = {"type": "object", "properties": {"device_id": {"type": "string", "pattern": "^R[0-9]+$"}},
          "required": ["device_id"], "additionalProperties": False}
s, b = req("PUT", UI + "/admin/servers/devices", body={"url": "http://127.0.0.1:1/mcp"}, token=rick_ui)
check("rule admin registers a server", s == 200, b)
s, b = req("PUT", UI + "/admin/servers/devices/tools/reboot_device", token=rick_ui, body={
    "description": "Reboot a router", "input_schema": schema, "setting": "REQUIRE_APPROVAL", "allowed_agents": ["agent-backend"]})
check("rule admin registers reboot_device", s == 200, b)
s, b = req("PUT", UI + "/admin/servers/devices/tools/x", token=uma_ui, body={
    "description": "x", "input_schema": schema, "setting": "ALLOW", "allowed_agents": ["agent-backend"]})
check("user admin cannot change tools", s == 403, b)
s, b = req("POST", UI + "/admin/enrolment-codes", body={"person_id": "11111111-0000-4000-8000-00000000a11c"}, token=rick_ui)
check("rule admin cannot issue enrolment codes", s == 403, b)
s, b = req("POST", UI + "/admin/enrolment-codes", body={"person_id": "11111111-0000-4000-8000-00000000a11c"}, token=uma_ui)
check("user admin issues alice a code", s == 200 and "code" in b, b)
code = b.get("code") if isinstance(b, dict) else ""
s, b = req("POST", UI + "/ui/enrolment/begin", body={"code": code}, token=alice_ui)
check("alice begins enrolment with the code", s == 200 and b["options"]["publicKey"]["rp"]["id"] == "localhost"
      and b["options"]["publicKey"]["authenticatorSelection"]["userVerification"] == "required", b)
s, b = req("POST", UI + "/ui/enrolment/begin", body={"code": code}, token=uma_ui)
check("someone else cannot use alice's code", s == 403, b)

s, b = rpc(alice_agent, "tools/list")
names = [t["name"] for t in b["result"]["tools"]]
check("agent sees reboot_device and gateway tools", names == ["reboot_device", "get_execution_result", "submit_approval"], names)
s, b = rpc(alice_agent, "tools/call", {"name": "reboot_device", "arguments": {"device_id": "R7"}})
sc = b["result"].get("structuredContent", {})
check("reboot_device is stored as PENDING", sc.get("status") == "PENDING", b)
ex = sc.get("execution_id")
s, b = req("GET", UI + "/ui/requests/" + ex, token=alice_ui)
check("alice's approval card comes from the gateway with a challenge", s == 200 and b["arguments"]["device_id"] == "R7"
      and b.get("notice", "").startswith("no passkey"), b)

s, b = req("GET", UI + "/ui/requests/" + ex, token=alice_agent)
check("agent token is refused by the UI API", s == 401, b)
s, b = rpc(alice_ui, "tools/list")
check("UI token is refused by the agent endpoint", s == 401, b)
s, b = req("POST", UI + "/ui/requests/" + ex + "/reject", token=uma_ui)
check("someone else cannot reject alice's request", s == 409, b)
s, b = req("POST", UI + "/ui/requests/" + ex + "/reject", token=alice_ui)
check("alice rejects her request", s == 200, b)
sys.exit(0 if all(results) else 1)
