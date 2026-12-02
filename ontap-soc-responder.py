#!/usr/bin/env python3
"""ontap-soc-responder: ONTAP ransomware alerts -> Mattermost alert card with response buttons.

ONTAP Autonomous Ransomware Protection (ARP) raises the EMS event callhome.arw.activity.seen. An EMS
notification destination of type rest-api POSTs it here. The responder looks up the context on ONTAP
(suspect files, SMB users on the volume, last clean snapshot) and posts a card in a Mattermost channel.
Analysts act from the card:

  SMB volume       Isolate  = close the users' SMB sessions + set their access on the share to No access
                   Restore  = volume snapshot restore to the newest snapshot taken before the attack
                   Close    = clear the ARP suspect state on ONTAP + remove the No access entries
  Trident volume   Stop     = scale the deployment that uses the PVC to 0   (K8S_ENABLED=1, needs kubectl)
                   Recover  = new PVC from the newest VolumeSnapshot before the attack, deployment moved to it
                   Close    = clear the ARP suspect state on ONTAP

Nothing runs automatically: every change on ONTAP or Kubernetes starts with a button click by a member of
the alert channel. All ONTAP calls are REST, as a limited ONTAP account, so they show up in ONTAP's audit log.

Configuration is read from environment variables (see responder.env.example). Python 3.9+ and `requests`.
"""
import hashlib, hmac, http.server, ipaddress, json, os, re, socket, socketserver, ssl, subprocess
import threading, time, traceback, uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.parse import quote

import requests

E = os.environ

# ---------------------------------------------------------------- settings
ONTAP = E["ONTAP_HOST"]                                    # cluster management name or address
ONTAP_AUTH = (E["ONTAP_USER"], E["ONTAP_PASSWORD"])
ONTAP_VERIFY = E.get("ONTAP_CA_BUNDLE") or True           # path to the CA that signed ONTAP's certificate
if E.get("ONTAP_INSECURE") == "1":                         # lab only: skip certificate checks
    ONTAP_VERIFY = False
    requests.packages.urllib3.disable_warnings()

MM = E["MM_URL"].rstrip("/") + "/api/v4"
MM_TOKEN = E["MM_BOT_TOKEN"]
MM_CHANNEL = E["MM_CHANNEL_ID"]
ALLOWED_USERS = {u.strip() for u in E.get("MM_ALLOWED_USERS", "").split(",") if u.strip()}

PUBLIC_URL = E["RESPONDER_URL"].rstrip("/")                # how Mattermost reaches this service
SECRET = E["RESPONDER_SECRET"]                             # also the last part of the webhook path
LISTEN = E.get("LISTEN", "0.0.0.0:8443")
TLS_CERT, TLS_KEY = E.get("TLS_CERT"), E.get("TLS_KEY")
EMS_ALLOWED = [ipaddress.ip_network(n.strip()) for n in E.get("EMS_ALLOWED_SOURCES", "").split(",") if n.strip()]
STATE = E.get("STATE_FILE", "/var/lib/ontap-soc-responder/incidents.json")
HOST_NAMES = dict(kv.split("=", 1) for kv in E.get("HOST_NAMES", "").split(",") if "=" in kv)
K8S = E.get("K8S_ENABLED") == "1"
DRILL_SOURCE = E.get("DRILL_SOURCE", "soc-drill")
SNAP_EXCLUDE = re.compile(E.get("SNAPSHOT_EXCLUDE", r"^Anti_ransomware"))

RED, AMBER, GREEN = "#D7263D", "#F2A541", "#5BB318"
INC, LOCK = {}, threading.Lock()


def log(event, **kw):
    print(json.dumps({"t": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event, **kw}), flush=True)


def save():
    os.makedirs(os.path.dirname(STATE) or ".", exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(INC, f, indent=1)
    os.replace(tmp, STATE)


def load():
    try:
        INC.update(json.load(open(STATE)))
    except FileNotFoundError:
        pass


# ---------------------------------------------------------------- ONTAP (REST only)
def ontap(method, path, **kw):
    r = requests.request(method, f"https://{ONTAP}/api{path}", auth=ONTAP_AUTH, verify=ONTAP_VERIFY, timeout=120, **kw)
    j = r.json() if r.text else {}
    if r.status_code >= 400 or (isinstance(j, dict) and j.get("error")):
        raise RuntimeError(f"{method} {path.split('?')[0]}: {(j.get('error') or {}).get('message', r.status_code)}")
    log("ontap", method=method, path=path.split("?")[0], status=r.status_code)
    return j


def records(path):
    return ontap("GET", path).get("records", [])


def volume_info(svm, vol):
    v = records(f"/storage/volumes?svm.name={svm}&name={vol}&fields=uuid,anti_ransomware")[0]
    arp = v.get("anti_ransomware", {})
    reports = arp.get("attack_reports") or []
    # attack_reports[].time is when ONTAP saw the attack begin. Per-file suspect times can be older,
    # so they are not used to pick the restore point.
    attack = reports[-1]["time"] if reports else None
    snaps = records(f"/storage/volumes/{v['uuid']}/snapshots?fields=name,create_time&order_by=create_time")
    clean = [s["name"] for s in snaps if not SNAP_EXCLUDE.search(s["name"])
             and (attack is None or ts(s["create_time"]) < ts(attack))]
    return {"uuid": v["uuid"], "probability": arp.get("attack_probability", "unknown"),
            "suspects": arp.get("suspect_files", []), "attack_time": attack, "clean": clean[-1] if clean else None}


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def host_name(addr):
    if addr in HOST_NAMES:
        return HOST_NAMES[addr]
    try:
        return socket.gethostbyaddr(addr)[0].split(".")[0].upper()
    except OSError:
        return addr


def smb_context(svm, vol):
    shares = records(f"/protocols/cifs/shares?svm.name={svm}&volume.name={vol}&fields=name,svm.uuid")
    if not shares:
        return None
    sessions = records(f"/protocols/cifs/sessions?svm.name={svm}&fields=user,client_ip,volumes")
    users = {}
    for s in sessions:
        if any(v.get("name") == vol for v in s.get("volumes", [])):
            users.setdefault(s["user"], set()).add(host_name(s.get("client_ip", "?")))
    return {"svm_uuid": shares[0]["svm"]["uuid"], "shares": [s["name"] for s in shares],
            "users": {u: sorted(h) for u, h in users.items()}}


def short_user(u):
    return u.split("\\")[-1]


# ---------------------------------------------------------------- Kubernetes (optional)
def kubectl(*args, stdin=None, check=True):
    r = subprocess.run(["kubectl", *args], input=stdin, capture_output=True, text=True, timeout=300)
    log("kubectl", args=" ".join(args)[:120], rc=r.returncode)
    if check and r.returncode:
        raise RuntimeError(f"kubectl {args[0]}: {r.stderr.strip()[-200:]}")
    return r.stdout


def k8s_context(vol, attack):
    pvs = json.loads(kubectl("get", "pv", "-o", "json"))["items"]
    pv = next((p for p in pvs if ((p["spec"].get("csi") or {}).get("volumeAttributes") or {}).get("internalName") == vol), None)
    if not pv or not pv["spec"].get("claimRef"):
        return None
    ns, claim = pv["spec"]["claimRef"]["namespace"], pv["spec"]["claimRef"]["name"]
    dep = next((d["metadata"]["name"] for d in json.loads(kubectl("get", "deploy", "-n", ns, "-o", "json"))["items"]
                if any((v.get("persistentVolumeClaim") or {}).get("claimName") == claim
                       for v in d["spec"]["template"]["spec"].get("volumes", []))), None)
    snaps = json.loads(kubectl("get", "volumesnapshot", "-n", ns, "-o", "json", check=False) or '{"items":[]}')["items"]
    good = sorted((s for s in snaps if s["spec"]["source"].get("persistentVolumeClaimName") == claim
                   and (s.get("status") or {}).get("readyToUse")
                   and (attack is None or ts(s["metadata"]["creationTimestamp"]) < ts(attack))),
                  key=lambda s: s["metadata"]["creationTimestamp"])
    return {"namespace": ns, "pvc": claim, "deployment": dep, "clean": good[-1]["metadata"]["name"] if good else None}


# ---------------------------------------------------------------- Mattermost
def mm(method, path, body=None):
    r = requests.request(method, MM + path, json=body, timeout=30, headers={"Authorization": f"Bearer {MM_TOKEN}"})
    if r.status_code >= 400:
        raise RuntimeError(f"Mattermost {method} {path}: HTTP {r.status_code}")
    return r.json() if r.text else {}


def sign(incident, action):
    return hmac.new(SECRET.encode(), f"{incident}:{action}".encode(), hashlib.sha256).hexdigest()


def labels(inc):
    if inc["kind"] == "smb":
        names = [short_user(u) for u in inc["users"]]
        iso = f"Isolate {names[0]}" if len(names) == 1 else "Isolate SMB users"
        return {"isolate": iso, "recover": f"Restore from {inc['clean']}", "resolve": "Restore access & close"}
    if inc["kind"] == "k8s":
        return {"isolate": f"Stop deploy/{inc['deployment']}", "recover": f"Recover from {inc['clean']}",
                "resolve": "Close incident"}
    return {"recover": f"Restore from {inc['clean']}", "resolve": "Close incident"}


def card(inc):
    f = [("Storage VM", inc["svm"], True), ("Volume", inc["volume"], True),
         ("Suspect files", ", ".join(f"{s['count']:,} · .{s['format']}" + (f" · {s['entropy']} entropy" if s.get("entropy") else "")
                                     for s in inc["suspects"]) or "under analysis", False),
         ("Attack probability", inc["probability"].capitalize(), True)]
    if inc["kind"] == "smb":
        who = "; ".join(f"{short_user(u)} on {', '.join(h)}" for u, h in inc["users"].items()) or "none connected"
        f += [("Share", ", ".join(inc["shares"]), True), ("SMB users on this volume", who, False)]
    if inc["kind"] == "k8s":
        f += [("Kubernetes", f"`{inc['namespace']}/{inc['pvc']}` (PVC)", False), ("Workload", f"deploy/{inc['deployment']}", False)]
    point = ("VolumeSnapshot" if inc["kind"] == "k8s" else "snapshot") + f" `{inc['clean']}`" if inc["clean"] else "none found"
    f += [("Clean restore point", point, False), ("MITRE ATT&CK", "T1486 · Data Encrypted for Impact", False)]
    done, running = inc["done"], inc.get("running")
    lines = [f":white_check_mark: {d['label']} · by {d['by']}" for d in done.values()]
    if running:
        lines.append(f":hourglass_flowing_sand: {labels(inc)[running]}…")
    if lines:
        f.append(("Response", "\n".join(lines), False))
    closed = "resolve" in done
    actions = []
    if not closed and not running:
        style = {"isolate": "danger", "recover": "primary", "resolve": "good"}
        for a, name in labels(inc).items():
            if a in done or (a == "recover" and not inc["clean"]):
                continue
            actions.append({"id": a, "name": name, "style": style[a], "type": "button",
                            "integration": {"url": f"{PUBLIC_URL}/mm/action",
                                            "context": {"incident": inc["id"], "action": a, "sig": sign(inc["id"], a)}}})
    return {"attachments": [{
        "fallback": f"Possible ransomware attack on {inc['svm']}/{inc['volume']}",
        "color": GREEN if closed else (AMBER if done else RED),
        "author_name": "ONTAP Autonomous Ransomware Protection",
        "title": ("Resolved: " if closed else "") + f"Possible ransomware attack on volume {inc['volume']}",
        "text": "" if closed else "ONTAP flagged abnormal file activity on this volume.",
        "fields": [{"title": t, "value": v, "short": s} for t, v, s in f],
        "actions": actions}]}


def refresh(inc):
    mm("PUT", f"/posts/{inc['post_id']}/patch", {"props": card(inc)})


def reply(inc, text):
    mm("POST", "/posts", {"channel_id": MM_CHANNEL, "root_id": inc["post_id"], "message": text})


# ---------------------------------------------------------------- incidents
def open_incident(svm, vol, source):
    with LOCK:
        if any(i["svm"] == svm and i["volume"] == vol and "resolve" not in i["done"] for i in INC.values()):
            log("duplicate", svm=svm, volume=vol)
            return
        inc = {"id": uuid.uuid4().hex[:10], "svm": svm, "volume": vol, "source": source, "done": {}, "running": None}
        INC[inc["id"]] = inc
    v = volume_info(svm, vol)
    inc.update(uuid=v["uuid"], probability=v["probability"], suspects=v["suspects"], attack_time=v["attack_time"], clean=v["clean"])
    smb = smb_context(svm, vol)
    k8s = k8s_context(vol, v["attack_time"]) if (K8S and not smb) else None
    if smb:
        inc.update(kind="smb", **smb)
    elif k8s:
        inc.update(kind="k8s", **k8s)
    else:
        inc.update(kind="volume")
    inc["post_id"] = mm("POST", "/posts", {"channel_id": MM_CHANNEL, "message": "", "props": card(inc)})["id"]
    log("incident_open", incident=inc["id"], svm=svm, volume=vol, kind=inc["kind"], source=source, clean=inc["clean"])
    save()


def act(inc, action, by):
    inc["running"] = action
    refresh(inc)
    log("action_start", incident=inc["id"], action=action, by=by)
    try:
        short, detail = PLAYBOOK[(inc["kind"], action)](inc)
        inc["done"][action] = {"label": short, "by": by}
        reply(inc, f":white_check_mark: **{short}**\n{detail}")
        log("action_done", incident=inc["id"], action=action, by=by)
    except Exception as e:
        traceback.print_exc()
        reply(inc, f":x: **{labels(inc)[action]} failed**\n`{str(e)[:300]}`")
        log("action_failed", incident=inc["id"], action=action, error=str(e))
    finally:
        inc["running"] = None
        refresh(inc)
        save()


def acl_path(inc, share, user=None):
    p = f"/protocols/cifs/shares/{inc['svm_uuid']}/{quote(share, safe='')}/acls"
    return p + (f"/{quote(user, safe='')}/windows" if user else "")


def smb_isolate(inc):
    if not inc["users"]:
        raise RuntimeError("no SMB users are connected to this volume")
    closed = 0
    for user in inc["users"]:
        for s in records(f"/protocols/cifs/sessions?svm.name={inc['svm']}&user={quote(user)}&fields=identifier,connection_id,node.uuid"):
            ontap("DELETE", f"/protocols/cifs/sessions/{s['node']['uuid']}/{inc['svm_uuid']}/{s['identifier']}/{s['connection_id']}")
            closed += 1
        for share in inc["shares"]:
            ontap("POST", acl_path(inc, share), json={"user_or_group": user, "type": "windows", "permission": "no_access"})
    names = ", ".join(short_user(u) for u in inc["users"])
    return (f"Isolated {names}", f"ONTAP closed {closed} SMB session{'s' * (closed != 1)} and set share "
            f"{', '.join(f'`{s}`' for s in inc['shares'])} to *No access* for {names}.")


def smb_recover(inc):
    if not inc["clean"]:
        raise RuntimeError("no snapshot from before the attack")
    # -force: the restore discards the newer snapshots ARP took during the attack
    ontap("POST", "/private/cli/volume/snapshot/restore",
          json={"vserver": inc["svm"], "volume": inc["volume"], "snapshot": inc["clean"], "force": True})
    return (f"Restored {inc['volume']} from {inc['clean']}",
            f"ONTAP rolled volume `{inc['volume']}` back to snapshot `{inc['clean']}`.")


def clear_suspect(inc):
    ontap("POST", "/private/cli/security/anti-ransomware/volume/attack/clear-suspect",
          json={"vserver": inc["svm"], "volume": inc["volume"], "false_positive": False})


def smb_resolve(inc):
    clear_suspect(inc)
    for user in inc["users"]:
        for share in inc["shares"]:
            try:
                ontap("DELETE", acl_path(inc, share, user))
            except RuntimeError as e:
                if "not found" not in str(e).lower() and "does not exist" not in str(e).lower():
                    raise
    names = ", ".join(short_user(u) for u in inc["users"]) or "Users"
    return "Incident closed", f"Attack confirmed and cleared on ONTAP. {names} can reach the share again."


def k8s_isolate(inc):
    kubectl("scale", "-n", inc["namespace"], f"deploy/{inc['deployment']}", "--replicas=0")
    return (f"Stopped deploy/{inc['deployment']}",
            f"Scaled `deploy/{inc['deployment']}` to 0. PVC `{inc['pvc']}` is kept as evidence.")


def k8s_recover(inc):
    if not inc["clean"]:
        raise RuntimeError("no VolumeSnapshot from before the attack")
    ns, new = inc["namespace"], inc["pvc"] + "-recovered"
    pvc = json.loads(kubectl("get", "pvc", "-n", ns, inc["pvc"], "-o", "json"))["spec"]
    kubectl("apply", "-f", "-", stdin=json.dumps({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": new, "namespace": ns},
        "spec": {"storageClassName": pvc["storageClassName"], "accessModes": pvc["accessModes"],
                 "resources": {"requests": {"storage": pvc["resources"]["requests"]["storage"]}},
                 "dataSource": {"apiGroup": "snapshot.storage.k8s.io", "kind": "VolumeSnapshot", "name": inc["clean"]}}}))
    kubectl("wait", "-n", ns, f"pvc/{new}", "--for=jsonpath={.status.phase}=Bound", "--timeout=300s")
    dep = json.loads(kubectl("get", "deploy", "-n", ns, inc["deployment"], "-o", "json"))
    vols = dep["spec"]["template"]["spec"]["volumes"]
    i = next(n for n, v in enumerate(vols) if (v.get("persistentVolumeClaim") or {}).get("claimName") == inc["pvc"])
    kubectl("patch", "-n", ns, f"deploy/{inc['deployment']}", "--type=json", "-p", json.dumps([
        {"op": "replace", "path": f"/spec/template/spec/volumes/{i}/persistentVolumeClaim/claimName", "value": new},
        {"op": "replace", "path": "/spec/replicas", "value": 1}]))
    kubectl("rollout", "status", "-n", ns, f"deploy/{inc['deployment']}", "--timeout=300s")
    return (f"Recovered deploy/{inc['deployment']}",
            f"New PVC `{new}` cloned from VolumeSnapshot `{inc['clean']}`. `deploy/{inc['deployment']}` runs on it.")


def plain_resolve(inc):
    clear_suspect(inc)
    return "Incident closed", "Attack confirmed and cleared on ONTAP."


def plain_recover(inc):
    return smb_recover(inc)


PLAYBOOK = {("smb", "isolate"): smb_isolate, ("smb", "recover"): smb_recover, ("smb", "resolve"): smb_resolve,
            ("k8s", "isolate"): k8s_isolate, ("k8s", "recover"): k8s_recover, ("k8s", "resolve"): plain_resolve,
            ("volume", "recover"): plain_recover, ("volume", "resolve"): plain_resolve}


# ---------------------------------------------------------------- EMS webhook
NS = "{http://www.netapp.com/filer/admin}"


def parse_ems(body):
    info = ET.fromstring(body).find(f"{NS}ems-message-info")
    params = {p.findtext(f"{NS}name"): p.findtext(f"{NS}value") for p in info.iter(f"{NS}parameter")}
    return info.findtext(f"{NS}message-name"), params, info.findtext(f"{NS}event") or ""


def target_of(name, params, text):
    if name == "callhome.arw.activity.seen":
        m = re.search(r'Volume: "([^"]+)".*Vserver: "([^"]+)"', text, re.S)
        return (m.group(2), m.group(1), "ontap-arp") if m else None
    if name == "app.log.notice" and params.get("eventSource") == DRILL_SOURCE:
        vol, svm = (params.get("subject") or "").split()[:2]
        return svm, vol, "drill"
    return None


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":      # ONTAP sends chunked XML
            data = b""
            while True:
                n = int(self.rfile.readline().strip().split(b";")[0], 16)
                if n == 0:
                    self.rfile.readline()
                    return data
                data += self.rfile.read(n)
                self.rfile.readline()
        return self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 1 << 20))

    def send(self, code, obj=None):
        data = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.send(200, {"ok": True}) if self.path == "/healthz" else self.send(404)

    def do_POST(self):
        data = self.body()
        try:
            if self.path == f"/ems/{SECRET}":
                self.ems(data)
            elif self.path == "/mm/action":
                self.action(data)
            else:
                log("rejected", path=self.path.split("/")[1] if "/" in self.path else "", src=self.client_address[0])
                self.send(404)
        except Exception as e:
            traceback.print_exc()
            log("error", error=str(e))
            self.send(500)

    def ems(self, data):
        src = ipaddress.ip_address(self.client_address[0])
        if EMS_ALLOWED and not any(src in n for n in EMS_ALLOWED):
            log("rejected", reason="source not allowed", src=str(src))
            return self.send(403)
        self.send(200)
        name, params, text = parse_ems(data)
        log("ems", name=name)
        t = target_of(name, params, text)
        if t:
            threading.Thread(target=guard, args=(open_incident, *t), daemon=True).start()

    def action(self, data):
        req = json.loads(data)
        ctx = req.get("context") or {}
        inc, action = INC.get(ctx.get("incident", "")), ctx.get("action", "")
        if not inc or not hmac.compare_digest(ctx.get("sig", ""), sign(inc["id"], action)):
            log("rejected", reason="bad signature")
            return self.send(403)
        # Mattermost sends the user id; check it ourselves instead of trusting user_name
        uid = req.get("user_id", "")
        try:
            mm("GET", f"/channels/{MM_CHANNEL}/members/{uid}")
            user = mm("GET", f"/users/{uid}")["username"]
        except RuntimeError:
            return self.send(200, {"ephemeral_text": "Only members of the alert channel can respond."})
        if ALLOWED_USERS and user not in ALLOWED_USERS:
            log("rejected", reason="user not allowed", user=user)
            return self.send(200, {"ephemeral_text": "You are not on the responder list for storage incidents."})
        with LOCK:
            if inc.get("running") or action in inc["done"] or "resolve" in inc["done"]:
                return self.send(200, {"ephemeral_text": "Already handled."})
            inc["running"] = action
        self.send(200, {})
        threading.Thread(target=guard, args=(act, inc, action, user), daemon=True).start()

    def log_message(self, *a):
        pass


def guard(fn, *args):
    try:
        fn(*args)
    except Exception as e:
        traceback.print_exc()
        log("error", step=fn.__name__, error=str(e))


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    load()
    host, port = LISTEN.rsplit(":", 1)
    srv = Server((host, int(port)), Handler)
    if TLS_CERT:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(TLS_CERT, TLS_KEY)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    log("start", listen=LISTEN, tls=bool(TLS_CERT), kubernetes=K8S, incidents=len(INC))
    srv.serve_forever()
