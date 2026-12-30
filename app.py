import base64
import json
import os
import queue
import re
import socket
import struct
import threading
import time
import requests
from pathlib import Path
from flask import Flask, request, jsonify
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

from major_login_pb2 import (
    send_major_login,
)
from get_login_data_pb2 import (
    send_getlogindata,
    parse_getlogindata_response,
)

try:
    from build_auth import build_auth_packet as _ExternalAuthPacket
    HAS_EXTERNAL_AUTH = True
except ImportError:
    _ExternalAuthPacket = None
    HAS_EXTERNAL_AUTH = False
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

STATIC_KEY = b'4>!?DMF*4U+:T$.4'
STATIC_IV = b'tru1*eN!tIC.b}j~'

CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
APP_ID = "100067"
OAUTH_URL = "https://100067.connect.garena.com/oauth/guest/token/grant"

REGION = "IND"
DEFAULT_EMOTE_ID = 909000001
RELEASE_VERSION = "OB56"
DEFAULT_CLIENT_HOST = "client.ind.freefiremobile.com"

ONLINE_OPCODES = (0x8D, 0x86, 0x67, 0x93, 0x95, 0x89, 0x7B, 0x69, 0x8F, 0x78, 0x83)
REGION_BYTE = {"IND": 0x14}

TEMPLATE_UID = b"18827556186"
TEMPLATE_CODE = b"9809812"
JOIN_TEMPLATE_B64 = (
    "CAQSzwoiCAEJChIZICcpKgc5ODA5ODEyMAZAAUq5CQoZSU5ESUFfTk9USU5JVD8xODgyNzU1NjE4NhAXGvcDd19ZUBQDCEQEAg4I"
    "U1YNB1ABWwMCWQJUVwQOVgAIU1ddAA9TAlMLABsAB0R0W0VBThoIFAAfGwAESQVRfHoLXm5Ja3l/Z05Eem5ff3wHcA1gfABxdQwV"
    "CU1jBV9hVV5oZ1J/BG9vB39EcU1+A0x3XWRWdH8FG1dZVkUZZn0adUhIA0pgXHB9Yl1jTmBYZlRZVwVUUVoPUX4DCXkCA3wKEQkL"
    "TVFcVll9V2Zac2gHHVNmUUMNA2Rgc35ES3pacAgUCkRMBmYXWmVnGm0LfEtrXEtaRHxeThl2E15OS3ALFgdLaHx2AWdqYlcAZH9r"
    "am9QYktERAF0AEJTS1BBBRIPSX1eQmJfY2ZIRldNYw9HDl0CAAB6XH14XlZQXwwVCQlKckdAe05hQ3J9WlQAZ3N5anx/d09iemUa"
    "WXpPBRIFRF9/e08HHUJ/Vn5Td2J9c0RweghCWHoJeVABVA8bDE1bSEl8TFNBfmB1eFBQUmxvY0RUam12BklTWlIIFAAIRFJsQGMG"
    "TGVNXXQXYWxaYH13YWBDXXBiT0AAbwgWAk5gVnpkSnAGVwx6dloTf3hNfExgBhxnanxaVwgMFQJJZlluSX0ZAXB7UQMcClZ8WXd9"
    "f0VPQm9QAE5aCxsHSnsMeVhZXGJ8aEFEAG1HeQ4AclAMcHENeW5lAAUiBHldVl0wDjoKEnB2YG9zZ2QcHEIIMi4xMzMuMTJIAlAC"
    "Wv0EA2JiU1E2ekhJMkFzSUFkVjJLeW9WbGRtZ201L3lmUE1Hd09oMmlnekdJd0xKKzRxb2JJZU1ybkxOUm1xU1kxcjh3Nm5Lb3M2"
    "Y1lqcEk0RWVUVnE2YWhLcUttN1hEVEc4UlFIWjNvOWpBMzFKbXZyRFFncmZXb3Z4YU5VbU9CNXF6UTlGZ0tGbEtqRS9hd25oOXhQ"
    "cTdqVUlxMVUxTHpreWIydXV1QXYzemRQYkxpbUQva1FwMVMxNEpjbmdyd2NtQUtvWmE0ZHpJOFkyanZ3ZTJ3QWVLbERxMU5VWSsx"
    "WDVhcXY3Unl1bDIzVVR0eUkzajBhbEI3NC91SkhGUC83NFhncVFHRHhzcDRJeUIxUWFDcWZ1M3I0VVdheUlMd1BXMGJjZC9sQkF4"
    "Um43RUg5aXhBUTdleEdVdWdHVzBVZ0NrMHBXenAvNWNWZVB0cTRybzlWRmNHN1VWbVlTY1oxZm1lWjdvUHIrNXpuemlSS1V5bUR1"
    "L1JhNHMyY2VUczVaKzFzZ1RwVXAwZk5mNXV5dzBDd1VzeTdsVTdzTGtVZWJ3NThjeGtSYkNVUUFTVWVudGk4NGNyazVhdks4aXVS"
    "elFsbVpNb3VSb1M4ZGhxWFo2NU1FTDlyVzFTWmFtMEVxNnRFajYxMHgxSEFjUzlVUlVLUG15OHg1QWc3Z2pqVnpIQU1DbWtUVXda"
    "TTVlYzFaazRFZ2lPd3dBbFhOeDFncGpoZW4zWlhCeTlYSFQyOXI0SkJlc3VYWlA0cEJlSkkwRjB3NGduRUFMaFZsZll2ekRiY3NO"
    "S3pRSVhvWjk4S0ZsYW01a1pTUlhiN0RkZ1NOVFhsV2xWWER3enFrPVoNCgRJREMxED0aA0lORFoNCgRJREMyEBEaA0lORGoCZW6C"
    "AQQ3T1IZogEFCAMQ+QKiAQUIBBCHA6IBBQgFEJ8BogEFCB0QyAGiAQQIFhBcogEFCA4QkAGiAQIIFboBFWFfNTg2OTU0NjgyNDM0"
    "MTM4Mzk3N9oBBAgCEAQ="
)

_equipped_emotes = set()
_equipped_lock = threading.Lock()


def AesEnc(data, key=STATIC_KEY, iv=STATIC_IV):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(data, 16))


def WriteVarint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def ReadVarint(b, i):
    n = s = 0
    while True:
        c = b[i]
        i += 1
        n |= (c & 0x7F) << s
        s += 7
        if not c & 0x80:
            return n, i


def PbBuild(fields):
    out = bytearray()
    for f, w, v in fields:
        out += WriteVarint(f << 3 | w)
        out += WriteVarint(v) if w == 0 else (WriteVarint(len(v)) + v if w == 2 else v)
    return bytes(out)


def PbParse(b):
    i, out = 0, []
    while i < len(b):
        k, i = ReadVarint(b, i)
        f, w = k >> 3, k & 7
        if f == 0:
            raise ValueError("field 0")
        if w == 0:
            v, i = ReadVarint(b, i)
        elif w == 2:
            l, i = ReadVarint(b, i)
            if i + l > len(b):
                raise ValueError("overrun")
            v, i = b[i:i + l], i + l
        elif w == 1:
            v, i = b[i:i + 8], i + 8
        elif w == 5:
            v, i = b[i:i + 4], i + 4
        else:
            raise ValueError("wire type")
        out.append((f, w, v))
    return out


def PbGet(fields, n):
    for f, w, v in fields:
        if f == n:
            return v


def Retarget(b, repl, depth=0):
    if b and all(32 <= c < 127 for c in b):
        for old, new in repl.items():
            b = b.replace(old, new)
        return b
    try:
        fields = PbParse(b)
        if depth < 8 and fields and PbBuild(fields) == b:
            return PbBuild([(f, w, Retarget(v, repl, depth + 1) if w == 2 else v)
                            for f, w, v in fields])
    except Exception:
        pass
    for old, new in repl.items():
        b = b.replace(old, new)
    return b


def Frame(ptype_hex, payload, key, iv):
    ct = AesEnc(payload, key, iv)
    return bytes.fromhex(ptype_hex) + struct.pack(">I", len(ct)) + ct


def Coerce16(Value):
    if Value is None:
        return None
    if isinstance(Value, bytes):
        if len(Value) == 16:
            return Value
        if len(Value) >= 32:
            try:
                return bytes.fromhex(Value.decode("ascii", "ignore"))[:16] or None
            except Exception:
                return None
        return None
    if isinstance(Value, str):
        S = Value.strip()
        if len(S) == 32:
            try:
                return bytes.fromhex(S)
            except Exception:
                pass
        try:
            B = base64.b64decode(S + "=" * (-len(S) % 4))
            if len(B) == 16:
                return B
        except Exception:
            pass
        try:
            B = S.encode("utf-8")
            if len(B) == 16:
                return B
        except Exception:
            pass
        try:
            B = S.encode("latin-1")
            if len(B) == 16:
                return B
        except Exception:
            pass
    return None


def ExtractJwt(LoginResp):
    V = LoginResp.get(8) if isinstance(LoginResp, dict) else None
    if isinstance(V, bytes):
        V = V.decode("utf-8", errors="ignore")
    if V and str(V).startswith("eyJ"):
        return str(V)
    return None


def ExtractKts(LoginResp):
    V = LoginResp.get(21) if isinstance(LoginResp, dict) else None
    if isinstance(V, int) and V > 1_000_000_000:
        return V
    return int(time.time())


def ExtractUid(LoginResp):
    V = LoginResp.get(1) if isinstance(LoginResp, dict) else None
    return V if isinstance(V, int) else None


def ExtractClientUrl(LoginResp):
    V = LoginResp.get(10) if isinstance(LoginResp, dict) else None
    if isinstance(V, bytes):
        V = V.decode("utf-8", errors="ignore")
    return str(V).strip() if V else ""


def Oauth(uid, password):
    session = requests.Session()
    session.verify = True
    payload = {
        "uid": uid,
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": CLIENT_SECRET,
        "client_id": APP_ID,
    }
    r = session.post(OAUTH_URL, data=payload, timeout=20)
    j = r.json()
    if not j.get("open_id") or not j.get("access_token"):
        raise RuntimeError("OAuth failed")
    return j["open_id"], j["access_token"], session


def BuildAuth(opcode, uid, kts, jwt, key, iv):
    enc = AesEnc(jwt.encode(), key, iv)
    return (bytes([opcode, REGION_BYTE.get(REGION, 0x14)])
            + int(uid).to_bytes(8, "big")
            + int(kts).to_bytes(4, "big")
            + b"\x00\x00\x00\x00"
            + struct.pack(">I", len(enc))
            + enc)


def BuildHeartbeat(key, iv):
    return Frame("0e14", b"\x08\x20", key, iv)


def BuildJoin(team_code, uid, key, iv):
    tpl = base64.b64decode("".join(JOIN_TEMPLATE_B64))
    return Frame("0514", Retarget(tpl, {
        TEMPLATE_UID: str(uid).encode(),
        TEMPLATE_CODE: str(team_code).encode(),
    }), key, iv)


def BuildEmote(my_uid, target_uid, emote_id, key, iv):
    inner = PbBuild([
        (1, 0, int(my_uid)),
        (2, 0, DEFAULT_EMOTE_ID),
        (5, 2, PbBuild([
            (1, 0, int(target_uid)),
            (3, 0, int(emote_id)),
        ])),
    ])
    return Frame("0514", PbBuild([
        (1, 0, 21),
        (2, 2, inner),
    ]), key, iv)


def BuildLeave(my_uid, key, iv):
    payload = PbBuild([
        (1, 0, 7),
        (2, 2, PbBuild([(1, 0, int(my_uid))])),
    ])
    return Frame("0514", payload, key, iv)


def RecvFrame(sock, timeout):
    sock.settimeout(timeout)

    def Need(n):
        buf = b""
        while len(buf) < n:
            c = sock.recv(n - len(buf))
            if not c:
                raise ConnectionError("closed")
            buf += c
        return buf

    try:
        h = Need(5)
    except socket.timeout:
        return None
    return h[:1].hex(), Need(struct.unpack(">I", h[1:])[0])


class Conn:
    def __init__(self, name, host, port, auth_packets, ping_packet, ping_every, on_frame):
        self.name = name
        self.host = host
        self.port = int(port)
        self.auth_packets = auth_packets
        self.ping_packet = ping_packet
        self.ping_every = ping_every
        self.on_frame = on_frame
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.alive = threading.Event()
        self.reconnect_lock = threading.Lock()
        self._spawn_lock = threading.Lock()
        self.sock = None
        self.first = None
        self.reader_thread = None
        self.pinger_thread = None

    def Connect(self):
        for opcode, pkt in self.auth_packets:
            try:
                s = socket.create_connection((self.host, self.port), timeout=15)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.sendall(pkt)
                first = RecvFrame(s, 4.0)
                if first:
                    self.sock = s
                    self.first = first
                    self.alive.set()
                    return
                s.close()
            except (ConnectionError, OSError, socket.timeout):
                continue
        raise RuntimeError(f"{self.name} server never answered the auth packet")

    def Start(self):
        self.on_frame(self.name, *self.first)
        self._SpawnWorkers()
        threading.Thread(target=self._Supervisor, daemon=True).start()

    def _SpawnWorkers(self):
        with self._spawn_lock:
            if self.reader_thread and self.reader_thread.is_alive():
                self.reader_thread.join(timeout=2.0)
            if self.pinger_thread and self.pinger_thread.is_alive():
                self.pinger_thread.join(timeout=2.0)
            self.reader_thread = threading.Thread(target=self._Reader, daemon=True)
            self.pinger_thread = threading.Thread(target=self._Pinger, daemon=True)
            self.reader_thread.start()
            self.pinger_thread.start()

    def Send(self, data):
        with self.lock:
            sock = self.sock
            if sock is None:
                raise OSError("not connected")
            sock.sendall(data)

    def _Reader(self):
        while not self.stop.is_set() and self.alive.is_set():
            sock = self.sock
            if sock is None:
                self.alive.clear()
                return
            try:
                f = RecvFrame(sock, 1.0)
            except (ConnectionError, OSError):
                self.alive.clear()
                return
            if f:
                self.on_frame(self.name, *f)

    def _Pinger(self):
        while not self.stop.is_set() and self.alive.is_set():
            try:
                self.Send(self.ping_packet)
            except (OSError, AttributeError):
                self.alive.clear()
                return
            self.stop.wait(self.ping_every)

    def _Supervisor(self):
        while not self.stop.is_set():
            self.stop.wait(0.5)
            if self.stop.is_set():
                return
            if not self.alive.is_set():
                self._ReconnectLoop()

    def _ReconnectLoop(self):
        with self.reconnect_lock:
            if self.alive.is_set() or self.stop.is_set():
                return
            while not self.stop.is_set():
                try:
                    self._CloseSocket()
                    self.Connect()
                    if self.stop.is_set():
                        return
                    self.on_frame(self.name, *self.first)
                    self._SpawnWorkers()
                    return
                except Exception:
                    pass
                self.stop.wait(1.0)

    def Ensure(self, timeout=5.0):
        if self.stop.is_set():
            return False
        if self.alive.is_set():
            return True
        if self.alive.wait(2.0):
            return True
        with self.reconnect_lock:
            if self.alive.is_set():
                return True
            if self.stop.is_set():
                return False
            try:
                self._CloseSocket()
                self.Connect()
                self._SpawnWorkers()
                return self.alive.wait(timeout)
            except Exception:
                return False

    def _CloseSocket(self):
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass
        self.sock = None

    def Close(self):
        self.stop.set()
        self._CloseSocket()


def TeamReply(ptype, body, my_uid):
    if ptype != "05":
        return None
    try:
        top = PbParse(body)
    except Exception:
        return None
    team = PbGet(top, 5)
    if isinstance(team, bytes):
        t = PbParse(team)
        uids = [PbGet(t, 1)] + [PbGet(PbParse(v), 1)
                                  for fn, w, v in t if fn == 6 and w == 2]
        return "joined", [u for u in uids if isinstance(u, int) and u != int(my_uid)]
    if PbGet(top, 3) is not None and PbGet(top, 2) == 5:
        return "failed", PbGet(top, 3)
    return None


class Bot:
    def __init__(self, uid, key, iv, jwt=None, client_url=None):
        self.uid = int(uid)
        self.key = key
        self.iv = iv
        self.jwt = jwt
        self.client_url = client_url or DEFAULT_CLIENT_HOST
        self.verdicts = queue.Queue()
        self.online = None

    def OnFrame(self, name, ptype, body):
        if name == "online":
            v = TeamReply(ptype, body, self.uid)
            if v:
                self.verdicts.put(v)

    def Join(self, code, wait=10.0):
        while not self.verdicts.empty():
            self.verdicts.get_nowait()
        self.online.Send(BuildJoin(code, self.uid, self.key, self.iv))
        try:
            return self.verdicts.get(timeout=wait)
        except queue.Empty:
            return None

    def Emote(self, target_uid, emote_id):
        pkt = BuildEmote(self.uid, target_uid, emote_id, self.key, self.iv)
        self.online.Send(pkt)

    def Leave(self):
        pkt = BuildLeave(self.uid, self.key, self.iv)
        self.online.Send(pkt)


app = Flask(__name__)
_api_lock = threading.Lock()


def LoadBotCredentials():
    config = Path(__file__).resolve().parent / "bot.txt"

    if not config.is_file():
        raise FileNotFoundError("bot.txt not found")

    data = {}

    for line in config.read_text(encoding="utf-8").splitlines():
        line = line.strip()

        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        data[key.strip().upper()] = value.strip()

    uid = data.get("BOT_UID", "")
    password = data.get("BOT_PASSWORD", "")

    if not uid or not password:
        raise RuntimeError("BOT_UID or BOT_PASSWORD missing in bot.txt")

    return uid, password


BOT_UID, BOT_PASSWORD = LoadBotCredentials()


def BuildOnlineAuthPackets(uid, kts, jwt, key, iv):
    packets = []

    if HAS_EXTERNAL_AUTH:
        try:
            pkt = _ExternalAuthPacket(
                "online", uid, REGION, kts, jwt, key, iv
            )
            if pkt:
                packets.append((None, pkt))
        except Exception:
            pass

    for op in ONLINE_OPCODES:
        pkt = BuildAuth(op, uid, kts, jwt, key, iv)
        packets.append((op, pkt))

    return packets


def ParseTargetUids(raw_values):
    seen = []
    for raw in raw_values:
        if not raw:
            continue
        for token in re.split(r"[,;\s]+", raw.strip()):
            if not token:
                continue
            if not token.isdigit():
                raise ValueError(f"target_uid must be numeric: {token!r}")
            uid_int = int(token)
            if uid_int not in seen:
                seen.append(uid_int)
    return seen


def ResolveClientHost(client_url, fallback=DEFAULT_CLIENT_HOST):
    if not client_url:
        return fallback
    host = str(client_url).strip()
    host = host.replace("https://", "").replace("http://", "")
    host = host.split("/")[0]
    return host if host else fallback


def SendEmoteEquipRequest(client_url, jwt, emote_id):
    if not client_url or not jwt:
        return False

    host = ResolveClientHost(client_url)

    payload = PbBuild([
        (1, 0, int(emote_id)),
        (2, 0, 1),
    ])
    encrypted = AesEnc(payload)

    headers = {
        "Host": host,
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": f"Bearer {jwt}",
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "Content-Length": str(len(encrypted)),
    }

    url = f"https://{host}/ChooseEmote"

    try:
        resp = requests.post(
            url, data=encrypted, headers=headers,
            timeout=20, verify=False
        )
        return resp.status_code == 200
    except Exception:
        return False


def EnsureEmoteEquipped(client_url, jwt, emote_id):
    eid = int(emote_id)

    with _equipped_lock:
        if eid in _equipped_emotes:
            return True

    if SendEmoteEquipRequest(client_url, jwt, eid):
        with _equipped_lock:
            _equipped_emotes.add(eid)
        return True

    return False


_session_lock = threading.Lock()
_session_bot = None


def EnsureSessionBot():
    global _session_bot
    with _session_lock:
        if _session_bot is not None and _session_bot.online is not None:
            if _session_bot.online.Ensure(5.0):
                return _session_bot
            _session_bot.online.Close()
            _session_bot = None

        with _equipped_lock:
            _equipped_emotes.clear()

        uid = BOT_UID.strip()
        password = BOT_PASSWORD.strip()

        if not uid or not password:
            raise RuntimeError("BOT_UID or BOT_PASSWORD missing")

        open_id, access_token, session = Oauth(uid, password)

        login_resp = send_major_login(
            session,
            access_token,
            open_id,
            region=REGION,
            platform=4
        )

        jwt = ExtractJwt(login_resp)
        key = Coerce16(login_resp.get(22))
        iv = Coerce16(login_resp.get(23))
        kts = ExtractKts(login_resp)
        bot_uid = ExtractUid(login_resp)
        client_url = ExtractClientUrl(login_resp)

        if not jwt or not key or not iv or not bot_uid:
            raise RuntimeError("MajorLogin incomplete")

        status, content = send_getlogindata(
            session,
            jwt,
            open_id,
            region=REGION,
            platform=4
        )

        if status != 200:
            raise RuntimeError(f"GetLoginData HTTP {status}")

        info = parse_getlogindata_response(content)
        online = info.get("online_ip_port", "")

        if not online or ":" not in online:
            raise RuntimeError("No online server available")

        EnsureEmoteEquipped(client_url, jwt, DEFAULT_EMOTE_ID)

        host, port = online.rsplit(":", 1)

        bot = Bot(bot_uid, key, iv, jwt=jwt, client_url=client_url)

        auth_packets = BuildOnlineAuthPackets(
            bot_uid, kts, jwt, key, iv
        )

        bot.online = Conn(
            "online",
            host,
            int(port),
            auth_packets,
            BuildHeartbeat(key, iv),
            10.0,
            bot.OnFrame
        )

        bot.online.Connect()
        bot.online.Start()

        _session_bot = bot
        return bot


def RunApiEmote(team_code, emote_id, target_uids=None):
    bot = EnsureSessionBot()

    EnsureEmoteEquipped(bot.client_url, bot.jwt, emote_id)

    verdict = bot.Join(team_code, wait=10.0)

    if verdict is None:
        raise RuntimeError("No team-join response")

    if verdict[0] != "joined":
        raise RuntimeError(f"Team join refused: {verdict[1]}")

    members = verdict[1]

    if target_uids:
        targets = list(dict.fromkeys(int(x) for x in target_uids))
    else:
        targets = list(dict.fromkeys(int(x) for x in members))

    if not targets:
        raise RuntimeError("No target UID")

    sent_to = []

    for uid_to_emote in targets:
        bot.Emote(uid_to_emote, int(emote_id))
        sent_to.append(uid_to_emote)
        time.sleep(0.15)

    time.sleep(4.0)

    bot.Leave()
    time.sleep(0.5)

    return {
        "Target_Uids": sent_to,
        "Target_Count": len(sent_to),
        "Emote_id": int(emote_id),
        "Tc": str(team_code),
        "Emote_Send_Successful": True,
        "message": "Emote Send Successful"
    }


@app.get("/rishu")
def RishuEndpoint():
    tc = (request.args.get("tc") or "").strip()
    emote_id = (request.args.get("emote_id") or "").strip()

    raw_targets = (
        request.args.getlist("target_uid")
        + request.args.getlist("target_uids")
    )

    if not tc.isdigit():
        return jsonify(
            Emote_Send_Successful=False,
            error="tc must be numeric"
        ), 400

    if not emote_id:
        emote_id = str(DEFAULT_EMOTE_ID)

    if not emote_id.isdigit():
        return jsonify(
            Emote_Send_Successful=False,
            error="emote_id must be numeric"
        ), 400

    try:
        target_uids = ParseTargetUids(raw_targets)
    except ValueError as exc:
        return jsonify(
            Emote_Send_Successful=False,
            error=str(exc)
        ), 400

    try:
        with _api_lock:
            result = RunApiEmote(
                tc,
                int(emote_id),
                target_uids if target_uids else None
            )

        return jsonify(result), 200

    except Exception as exc:
        return jsonify(
            Emote_Send_Successful=False,
            error=str(exc)
        ), 500


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", "5000")),
        threaded=True
    )