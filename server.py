"""Melia: маленький сервер для акаунтів і чату. Запуск: python server.py
Бібліотеки ставити не треба. Усі дані лежать у папці data поруч:
  data/users/пошта.json  один файл = один акаунт. Видалиш файл, і акаунта більше немає.
  data/chat.json         повідомлення чату
Паролі у файлах зберігаються тільки у вигляді хешу, прочитати їх не можна.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import threading
import time
import webbrowser
from urllib.parse import parse_qs, quote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
USERS = DATA / "users"
CHAT = DATA / "chat.json"
SESSIONS = DATA / "sessions.json"
POSTS = DATA / "posts.json"
UPLOADS = DATA / "uploads"
MAX_UPLOAD = 25 * 1024 * 1024      # один файл, байтів
MAX_PER_USER = 500 * 1024 * 1024   # скільки всього одна людина може завантажити
EMAIL = re.compile(r"[a-z0-9._+-]{1,64}@[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63}){1,4}")
LOCK = threading.Lock()
online = {}    # хто зараз на сайті
presence = {}  # id користувача -> (час останнього сигналу, "mobile" або "desktop", id відвідувача)
attempts = {}  # захист від підбору пароля


class Fail(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def read(path, default):
    # Якщо файл пошкоджений, тут буде помилка, і ми його НЕ перезапишемо.
    try:
        return json.loads(path.read_text("utf-8-sig"))
    except FileNotFoundError:
        return default


def write(path, value):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2), "utf-8")
    os.replace(tmp, path)


def user_file(email):
    return USERS / (email + ".json")


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()


def photo_version(user):
    # Змінюється разом із фото, щоб браузер не показував старе.
    return hashlib.sha256(user["photo"].encode()).hexdigest()[:12] if user.get("photo") else ""


def public(user):
    return {"id": user["id"], "name": user["name"], "email": user["email"],
            "color": user["color"], "photo": photo_version(user), "bio": user.get("bio", "")}


def new_session(user, remember):
    token = secrets.token_urlsafe(32)
    now = time.time()
    sessions = {k: v for k, v in read(SESSIONS, {}).items() if v["until"] > now}
    sessions[digest(token)] = {"email": user["email"], "id": user["id"],
                               "until": now + (30 if remember else 1) * 86400}
    write(SESSIONS, sessions)
    return {"token": token, "user": public(user)}


def current_user(token):
    session = read(SESSIONS, {}).get(digest(token))
    if session and session["until"] > time.time():
        user = read(user_file(session["email"]), None)
        if user and user["id"] == session["id"]:
            return user
    raise Fail(401, "Увійди ще раз.")


def check_photo(data_url):
    if not data_url:
        return ""
    prefix = "data:image/jpeg;base64,"
    try:
        if not data_url.startswith(prefix):
            raise ValueError
        raw = base64.b64decode(data_url[len(prefix):], validate=True)
    except (ValueError, AttributeError):
        raise Fail(400, "Не вдалося прочитати фото.")
    if not raw.startswith(b"\xff\xd8\xff") or len(raw) > 250_000:
        raise Fail(400, "Фото не підходить. Спробуй інше.")
    return data_url[len(prefix):]


def limit(ip):
    now = time.time()
    recent = [t for t in attempts.get(ip, []) if now - t < 60]
    if len(recent) >= 30:
        raise Fail(429, "Забагато спроб. Зачекай хвилину.")
    attempts[ip] = recent + [now]


def register(body):
    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))
    if not EMAIL.fullmatch(email):
        raise Fail(400, "Перевір, чи правильно написана пошта.")
    if not 6 <= len(password) <= 200:
        raise Fail(400, "Пароль має бути від 6 символів.")
    if user_file(email).exists():
        raise Fail(409, "Ця пошта вже зареєстрована. Повернися до входу.")
    first = " ".join(str(body.get("first", "")).split())
    last = " ".join(str(body.get("last", "")).split())
    if not (0 < len(first) <= 30 and 0 < len(last) <= 30):
        raise Fail(400, "Впиши ім’я та прізвище (до 30 символів кожне).")
    color = body.get("color")
    salt = secrets.token_hex(16)
    user = {
        "email": email,
        "name": first + " " + last,
        "created": time.strftime("%Y-%m-%d %H:%M"),
        "color": color if isinstance(color, int) and 0 <= color < 7 else 0,
        "id": secrets.token_hex(8),
        "salt": salt,
        "password_hash": password_hash(password, salt),
        "photo": check_photo(body.get("photo")),
    }
    write(user_file(email), user)
    return new_session(user, body.get("remember"))


def login(body):
    email = str(body.get("email", "")).strip().lower()
    user = read(user_file(email), None) if EMAIL.fullmatch(email) else None
    password = str(body.get("password", ""))[:200]
    if not user:
        raise Fail(401, "Ви ще не зареєстровані. Натисніть «Реєстрація».")
    if not hmac.compare_digest(password_hash(password, user["salt"]), user["password_hash"]):
        raise Fail(401, "Неправильний пароль.")
    return new_session(user, body.get("remember"))


def change_photo(user, body):
    photo = check_photo(body.get("photo"))
    if not photo:
        raise Fail(400, "Обери фото.")
    user["photo"] = photo
    write(user_file(user["email"]), user)
    return {"user": public(user)}


def change_profile(user, body):
    # Нік і «Опис про себе»: зберігаються автоматично, всі інші бачать оновлене одразу.
    if "name" in body:
        name = " ".join(str(body["name"]).split())
        if not 1 <= len(name) <= 60:
            raise Fail(400, "Нік має бути від 1 до 60 символів.")
        user["name"] = name
    if "bio" in body:
        lines = [" ".join(line.split()) for line in str(body["bio"]).replace("\r", "").split("\n")]
        bio = "\n".join(lines).strip()
        while "\n\n\n" in bio:
            bio = bio.replace("\n\n\n", "\n\n")
        if len(bio) > 300:
            raise Fail(400, "Опис має бути до 300 символів.")
        user["bio"] = bio
    write(user_file(user["email"]), user)
    return {"user": public(user)}


def card(person, friends):
    # Тільки те, що можна бачити іншим: без пошти й пароля.
    return {"id": person["id"], "name": person["name"], "color": person["color"],
            "photo": photo_version(person), "friend": person["id"] in friends}


def people():
    return [read(file, {}) for file in sorted(USERS.glob("*.json"))]


def search_users(user, query):
    # Порожній запит = усі люди (для розділу «Люди»), інакше пошук за частиною імені.
    wanted = " ".join(query.split()).casefold()
    friends = user.get("friends", [])
    incoming = user.get("friend_requests", [])
    found = []
    for p in sorted(people(), key=lambda p: p["name"].casefold()):
        if p["id"] != user["id"] and wanted in p["name"].casefold():
            item = card(p, friends)
            item["sentRequest"] = user["id"] in p.get("friend_requests", [])
            item["incoming"] = p["id"] in incoming
            found.append(item)
    return {"users": found[:200]}


def one_user(user, wanted):
    for p in people():
        if p["id"] == wanted:
            friends = (user or {}).get("friends", [])
            known = p.get("friends", [])
            friend_cards = [card(person, friends) for person in people()
                            if person.get("id") in known and person.get("id") != p["id"]]
            user_card = card(p, friends)
            user_card["sentRequest"] = bool(user and user["id"] in p.get("friend_requests", []))
            seen = presence.get(p["id"])
            user_card["bio"] = p.get("bio", "")
            user_card["online"] = bool(seen and time.time() - seen[0] < 40)
            user_card["device"] = seen[1] if seen else ""
            return {"user": user_card, "friends": friend_cards}
    raise Fail(404, "Цього акаунта вже немає.")


def friend_list(user):
    friends = user.get("friends", [])
    return {"users": [card(p, friends) for p in people() if p["id"] in friends]}


def set_friend(user, body):
    other = str(body.get("id", ""))
    other_user = next((p for p in people() if p.get("id") == other), None)
    if not other_user or other == user["id"]:
        raise Fail(404, "Цього користувача не знайдено.")
    user_friends = set(user.get("friends", []))
    other_friends = set(other_user.get("friends", []))
    user_requests = set(user.get("friend_requests", []))
    other_requests = set(other_user.get("friend_requests", []))
    sent = accepted = False
    if body.get("add"):
        if user["id"] in user_requests or user["id"] in other_friends:
            user_friends.add(other)
            other_friends.add(user["id"])
            user_requests.discard(other)
            other_requests.discard(user["id"])
            accepted = True
        elif other not in user_friends:
            other_requests.add(user["id"])
            sent = True
    else:
        user_friends.discard(other)
        other_friends.discard(user["id"])
        user_requests.discard(other)
        other_requests.discard(user["id"])
    user["friends"] = sorted(user_friends)
    user["friend_requests"] = sorted(user_requests)
    other_user["friends"] = sorted(other_friends)
    other_user["friend_requests"] = sorted(other_requests)
    write(user_file(user["email"]), user)
    write(user_file(other_user["email"]), other_user)
    result = friend_list(user)
    result.update({"sentRequest": sent, "accepted": accepted})
    return result


def friend_requests(user, body=None):
    all_users = people()
    by_id = {p.get("id"): p for p in all_users}
    incoming = set(user.get("friend_requests", []))
    # Підхоплюємо односторонні дружби, створені старою версією сайту.
    incoming.update(p.get("id") for p in all_users
                    if user["id"] in p.get("friends", []) and p.get("id") not in user.get("friends", []))
    if body is not None:
        requester_id = str(body.get("id", ""))
        requester = by_id.get(requester_id)
        if not requester or requester_id not in incoming:
            raise Fail(404, "Запрошення вже недоступне.")
        incoming.discard(requester_id)
        user["friend_requests"] = sorted(incoming)
        if body.get("accept"):
            user["friends"] = sorted(set(user.get("friends", [])) | {requester_id})
            requester["friends"] = sorted(set(requester.get("friends", [])) | {user["id"]})
        else:
            requester["friends"] = sorted(set(requester.get("friends", [])) - {user["id"]})
        requester["friend_requests"] = sorted(set(requester.get("friend_requests", [])) - {user["id"]})
        write(user_file(user["email"]), user)
        write(user_file(requester["email"]), requester)
    cards = [card(by_id[rid], user.get("friends", [])) for rid in incoming if rid in by_id]
    return {"users": sorted(cards, key=lambda p: p["name"].casefold())}


def delete_account(user):
    user_file(user["email"]).unlink()
    write(SESSIONS, {k: v for k, v in read(SESSIONS, {}).items() if v["id"] != user["id"]})
    messages = read(CHAT, [])
    for m in messages:
        if m["uid"] == user["id"]:
            m["email"] = ""
    write(CHAT, messages)
    kept = []
    for p in read(POSTS, []):
        if user["id"] in (p["page"], p["uid"]):
            if p.get("file"):
                drop_upload(p["file"]["id"])
        else:
            kept.append(p)
    write(POSTS, kept)


FILE_TYPES = {  # розширення -> (вид, mime). Усе інше віддається тільки як завантаження (так безпечно).
    "image": {"jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png", "gif": "image/gif",
              "webp": "image/webp", "bmp": "image/bmp"},
    "video": {"mp4": "video/mp4", "m4v": "video/mp4", "webm": "video/webm", "mov": "video/quicktime",
              "ogv": "video/ogg"},
    "audio": {"mp3": "audio/mpeg", "wav": "audio/wav", "ogg": "audio/ogg", "oga": "audio/ogg",
              "opus": "audio/ogg", "m4a": "audio/mp4", "aac": "audio/aac", "flac": "audio/flac",
              "weba": "audio/webm"},
}
FILE_ID = re.compile(r"[0-9a-f]{24}")


def file_kind(name):
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    for kind, table in FILE_TYPES.items():
        if ext in table:
            return kind, table[ext]
    return "file", "application/octet-stream"


def upload_meta(file_id):
    file_id = str(file_id or "")
    return read(UPLOADS / (file_id + ".json"), None) if FILE_ID.fullmatch(file_id) else None


def attach(user, file_id):
    # Прикріпити можна тільки файл, який завантажив ти сам.
    if not file_id:
        return None
    meta = upload_meta(file_id)
    if not meta or meta.get("uid") != user["id"]:
        raise Fail(400, "Файл не знайдено. Завантаж його ще раз.")
    return {"id": meta["id"], "name": meta["name"], "kind": meta["kind"], "size": meta["size"]}


def drop_upload(file_id):
    if FILE_ID.fullmatch(str(file_id or "")):
        for suffix in ("", ".json"):
            try:
                (UPLOADS / (file_id + suffix)).unlink()
            except OSError:
                pass


def file_label(file):
    if not file:
        return ""
    return {"image": "🖼 Фото", "video": "🎬 Відео", "audio": "🎵 Аудіо"}.get(file.get("kind"), "📎 " + file.get("name", "Файл"))


def cleanup_uploads():
    # Файли, які завантажили, але так і не надіслали, видаляємо через добу.
    if not UPLOADS.exists():
        return
    used = set()
    for path in (CHAT, DATA / "private_chat.json", POSTS):
        for item in read(path, []):
            if item.get("file"):
                used.add(item["file"].get("id"))
    limit = time.time() - 86400
    for meta_path in UPLOADS.glob("*.json"):
        meta = read(meta_path, {})
        if meta.get("id") not in used and meta.get("ts", 0) / 1000 < limit:
            drop_upload(meta.get("id"))
    for part in UPLOADS.glob("*.part"):
        if part.stat().st_mtime < limit:
            part.unlink()


def chat_list():
    people, result = {}, []
    for m in read(CHAT, [])[-100:]:
        email = m.get("email", "")
        if email not in people:
            people[email] = read(user_file(email), None) if email else None
        user = people[email]
        alive = bool(user) and user["id"] == m["uid"]
        result.append({"id": m["uid"], "text": m["text"], "ts": m["ts"],
                       "name": user["name"] if alive else "",
                       "color": user["color"] if alive else -1,
                       "photo": photo_version(user) if alive else "", "file": m.get("file")})
    return {"messages": result}


def send_message(user, body):
    text = str(body.get("text", "")).strip()
    file = attach(user, body.get("file"))
    if len(text) > 500 or not (text or file):
        raise Fail(400, "Повідомлення має бути від 1 до 500 символів.")
    messages = read(CHAT, [])
    messages.append({"uid": user["id"], "email": user["email"], "text": text, "ts": int(time.time() * 1000), "file": file})
    write(CHAT, messages[-1000:])
    return {"ok": True}


def private_messages(user, other_id, body=None):
    other = next((p for p in people() if p.get("id") == other_id), None)
    if not other or other_id == user["id"]:
        raise Fail(404, "Цього користувача не знайдено.")
    messages = read(DATA / "private_chat.json", [])
    if body is not None:
        text = str(body.get("text", "")).strip()
        file = attach(user, body.get("file"))
        if len(text) > 500 or not (text or file):
            raise Fail(400, "Повідомлення має бути від 1 до 500 символів.")
        messages.append({"from": user["id"], "to": other_id, "text": text, "ts": int(time.time()*1000), "read": False, "file": file})
        write(DATA / "private_chat.json", messages[-2000:])
    unread = sum(1 for m in messages if m["to"] == user["id"] and not m.get("read"))
    if body is None:
        for m in messages:
            if m["to"] == user["id"] and m["from"] == other_id:
                m["read"] = True
        write(DATA / "private_chat.json", messages)
    result = [{"from":m["from"],"text":m["text"],"ts":m["ts"],"file":m.get("file")} for m in messages if {m["from"],m["to"]} == {user["id"],other_id}][-100:]
    return {"messages": result, "unread": unread}


def private_unread(user):
    return {"count": sum(1 for m in read(DATA / "private_chat.json", []) if m["to"] == user["id"] and not m.get("read"))}


def private_inbox(user):
    messages = read(DATA / "private_chat.json", [])
    all_users = {p.get("id"): p for p in people()}
    threads = {}
    for message in messages:
        if user["id"] not in (message.get("from"), message.get("to")):
            continue
        other_id = message["to"] if message["from"] == user["id"] else message["from"]
        other = all_users.get(other_id)
        if not other:
            continue
        item = threads.setdefault(other_id, {"user": card(other, user.get("friends", [])), "unread": 0})
        if not item.get("last") or message.get("ts", 0) >= item["last"].get("ts", 0):
            item["last"] = {"text": message.get("text", "") or file_label(message.get("file")), "ts": message.get("ts", 0)}
        if message.get("to") == user["id"] and not message.get("read"):
            item["unread"] += 1
    conversations = sorted(threads.values(), key=lambda item: item.get("last", {}).get("ts", 0), reverse=True)
    return {"conversations": conversations}


def posts_list(viewer, page_id):
    # Стіна сторінки: нові пости зверху. Бачити можуть усі, писати — лише зареєстровані.
    if not any(p.get("id") == page_id for p in people()):
        raise Fail(404, "Цього акаунта вже немає.")
    by_id = {p["id"]: p for p in people()}
    result = []
    for post in reversed([p for p in read(POSTS, []) if p["page"] == page_id]):
        author = by_id.get(post["uid"])
        mine = bool(viewer) and (viewer["id"] == post["uid"] or viewer["id"] == page_id)
        result.append({"id": post["id"], "text": post["text"], "ts": post["ts"], "uid": post["uid"],
                       "name": author["name"] if author else "", "color": author["color"] if author else -1,
                       "photo": photo_version(author) if author else "", "canDelete": mine,
                       "file": post.get("file")})
    return {"posts": result[:100]}


def posts_write(user, body):
    posts = read(POSTS, [])
    if body.get("delete"):
        wanted = str(body["delete"])
        post = next((p for p in posts if p["id"] == wanted), None)
        if not post:
            raise Fail(404, "Пост не знайдено.")
        if user["id"] not in (post["uid"], post["page"]):
            raise Fail(403, "Видалити пост може його автор або власник сторінки.")
        write(POSTS, [p for p in posts if p["id"] != wanted])
        if post.get("file"):
            drop_upload(post["file"]["id"])
        return {"ok": True}
    page = str(body.get("id", ""))
    if not any(p.get("id") == page for p in people()):
        raise Fail(404, "Цього акаунта вже немає.")
    text = str(body.get("text", "")).strip()
    file = attach(user, body.get("file"))
    if len(text) > 1000 or not (text or file):
        raise Fail(400, "Пост має бути від 1 до 1000 символів.")
    posts.append({"id": secrets.token_hex(6), "page": page, "uid": user["id"], "text": text,
                  "ts": int(time.time() * 1000), "file": file})
    write(POSTS, posts[-5000:])
    return {"ok": True}


def leave_online(visitor):
    # Вкладку закрито або згорнуто: прибираємо відвідувача одразу, не чекаючи 40 секунд.
    visitor = visitor[:40]
    online.pop(visitor, None)
    for key in [k for k, v in presence.items() if v[2] == visitor]:
        del presence[key]
    return {"ok": True}


def count_online(visitor, user=None, device=""):
    now = time.time()
    for key in [k for k, t in online.items() if now - t > 40]:
        del online[key]
    for key in [k for k, v in presence.items() if now - v[0] > 600]:
        del presence[key]
    if user:
        presence[user["id"]] = (now, "mobile" if device == "m" else "desktop", visitor[:40])
    if visitor and len(online) < 5000:
        online[visitor[:40]] = now
    return {"online": max(1, len(online))}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body, kind="application/json; charset=utf-8", cache="no-store"):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        try:
            size = int(self.headers.get("Content-Length") or 0)
            if not 0 <= size <= 400_000:
                raise Fail(413, "Занадто великий запит.")
            value = json.loads(self.rfile.read(size) or b"{}")
            if not isinstance(value, dict):
                raise ValueError
            return value
        except ValueError:
            raise Fail(400, "Неправильний запит.")

    def upload(self, token, query):
        with LOCK:
            user = current_user(token)
            used = sum(read(f, {}).get("size", 0) for f in UPLOADS.glob("*.json") if read(f, {}).get("uid") == user["id"]) if UPLOADS.exists() else 0
        size = int(self.headers.get("Content-Length") or 0)
        if size <= 0:
            raise Fail(400, "Файл порожній.")
        if size > MAX_UPLOAD:
            raise Fail(413, "Файл завеликий. Максимум %d МБ." % (MAX_UPLOAD // 1048576))
        if used + size > MAX_PER_USER:
            raise Fail(413, "Ти вже завантажив(ла) забагато файлів. Видали старі пости з файлами.")
        name = parse_qs(query).get("name", ["файл"])[0]
        name = re.sub(r'[\\/\x00-\x1f"<>|?*:]', "_", name).strip(". ")[:120] or "файл"
        UPLOADS.mkdir(parents=True, exist_ok=True)
        file_id = secrets.token_hex(12)
        part, left = UPLOADS / (file_id + ".part"), size
        with open(part, "wb") as out:  # пишемо шматками, щоб великий файл не займав пам'ять
            while left > 0:
                chunk = self.rfile.read(min(65536, left))
                if not chunk:
                    break
                out.write(chunk)
                left -= len(chunk)
        if left > 0:
            part.unlink()
            raise Fail(400, "Завантаження перервано.")
        kind, mime = file_kind(name)
        with LOCK:
            os.replace(part, UPLOADS / file_id)
            write(UPLOADS / (file_id + ".json"), {"id": file_id, "name": name, "mime": mime, "kind": kind,
                                                   "size": size, "uid": user["id"], "ts": int(time.time() * 1000)})
        return {"file": {"id": file_id, "name": name, "kind": kind, "size": size}}

    def serve_upload(self, file_id, query):
        meta = upload_meta(file_id)
        path = UPLOADS / file_id
        if not meta or not path.is_file():
            raise Fail(404, "Файл не знайдено.")
        total = path.stat().st_size
        start, end, status = 0, total - 1, 200
        match = re.fullmatch(r"bytes=(\d*)-(\d*)", self.headers.get("Range", "").strip())
        if match and (match.group(1) or match.group(2)):  # перемотка відео й аудіо
            if match.group(1):
                start = int(match.group(1))
                end = int(match.group(2)) if match.group(2) else total - 1
            else:
                start, end = max(0, total - int(match.group(2))), total - 1
            end = min(end, total - 1)
            if start > end:
                self.send_response(416)
                self.send_header("Content-Range", "bytes */%d" % total)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            status = 206
        inline = meta["kind"] != "file" and "dl" not in parse_qs(query)
        self.send_response(status)
        self.send_header("Content-Type", meta["mime"])
        self.send_header("Content-Length", str(end - start + 1))
        self.send_header("Accept-Ranges", "bytes")
        if status == 206:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, total))
        self.send_header("Content-Disposition", ("inline" if inline else "attachment") + "; filename*=UTF-8''" + quote(meta["name"]))
        self.send_header("Cache-Control", "private, max-age=86400")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "sandbox")
        self.end_headers()
        try:
            with open(path, "rb") as f:
                f.seek(start)
                left = end - start + 1
                while left > 0:
                    chunk = f.read(min(65536, left))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    left -= len(chunk)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def handle_request(self, method):
        path, _, query = self.path.partition("?")
        token = self.headers.get("Authorization", "")[7:]
        try:
            # Віддаємо тільки сторінку сайту. Файли з папки data напряму не відкриваються.
            if method == "GET" and path in ("/", "/Melia.html"):
                return self.reply(200, (ROOT / "Melia.html").read_bytes(), "text/html; charset=utf-8")
            if method == "GET" and path.startswith("/avatar/"):
                wanted = path[len("/avatar/"):]
                for file in USERS.glob("*.json"):
                    user = read(file, {})
                    if user.get("id") == wanted and user.get("photo"):
                        return self.reply(200, base64.b64decode(user["photo"]), "image/jpeg", "max-age=300")
                raise Fail(404, "Немає фото.")
            if method == "GET" and path.startswith("/files/"):
                return self.serve_upload(path[len("/files/"):], query)
            if method == "POST" and path == "/api/upload":
                return self.reply(200, self.upload(token, query))
            body = self.body() if method == "POST" else {}
            with LOCK:
                if (method, path) == ("POST", "/api/leave"):
                    result = leave_online(parse_qs(query).get("v", [""])[0])
                elif (method, path) == ("GET", "/api/online"):
                    wanted = parse_qs(query)
                    viewer = None
                    try:
                        viewer = current_user(token)
                    except Fail:
                        pass
                    result = count_online(wanted.get("v", [""])[0], viewer, wanted.get("d", [""])[0])
                elif (method, path) == ("GET", "/api/chat"):
                    result = chat_list()
                elif (method, path) == ("POST", "/api/chat"):
                    result = send_message(current_user(token), body)
                elif method == "POST" and path in ("/api/register", "/api/login"):
                    limit(self.client_address[0])
                    result = register(body) if path.endswith("register") else login(body)
                elif (method, path) == ("GET", "/api/me"):
                    result = {"user": public(current_user(token))}
                elif (method, path) == ("GET", "/api/users"):
                    result = search_users(current_user(token), parse_qs(query).get("q", [""])[0][:60])
                elif (method, path) == ("GET", "/api/user"):
                    viewer = None
                    try:
                        viewer = current_user(token)
                    except Fail as error:
                        if error.status != 401:
                            raise
                    result = one_user(viewer, parse_qs(query).get("id", [""])[0])
                elif (method, path) == ("GET", "/api/posts"):
                    viewer = None
                    try:
                        viewer = current_user(token)
                    except Fail as error:
                        if error.status != 401:
                            raise
                    result = posts_list(viewer, parse_qs(query).get("id", [""])[0])
                elif (method, path) == ("POST", "/api/posts"):
                    result = posts_write(current_user(token), body)
                elif (method, path) == ("GET", "/api/messages/unread"):
                    result = private_unread(current_user(token))
                elif (method, path) == ("GET", "/api/messages/inbox"):
                    result = private_inbox(current_user(token))
                elif path == "/api/messages" and method in ("GET", "POST"):
                    user = current_user(token)
                    other = parse_qs(query).get("id", [""])[0]
                    result = private_messages(user, other, body if method == "POST" else None)
                elif (method, path) == ("GET", "/api/friends"):
                    result = friend_list(current_user(token))
                elif (method, path) == ("POST", "/api/friends"):
                    result = set_friend(current_user(token), body)
                elif path == "/api/friend-requests" and method in ("GET", "POST"):
                    result = friend_requests(current_user(token), body if method == "POST" else None)
                elif (method, path) == ("POST", "/api/profile"):
                    result = change_profile(current_user(token), body)
                elif (method, path) == ("POST", "/api/photo"):
                    result = change_photo(current_user(token), body)
                elif (method, path) == ("DELETE", "/api/me"):
                    delete_account(current_user(token))
                    result = {"ok": True}
                elif (method, path) == ("POST", "/api/logout"):
                    sessions = read(SESSIONS, {})
                    sessions.pop(digest(token), None)
                    write(SESSIONS, sessions)
                    result = {"ok": True}
                else:
                    raise Fail(404, "Не знайдено.")
            self.reply(200, result)
        except Fail as e:
            self.reply(e.status, {"error": str(e)})
        except Exception as e:
            print("Помилка:", repr(e))
            self.reply(500, {"error": "Помилка на сервері. Подивись у вікно, де запущений server.py."})

    def do_GET(self):
        self.handle_request("GET")

    def do_POST(self):
        self.handle_request("POST")

    def do_DELETE(self):
        self.handle_request("DELETE")


def lan_address():
    # IP цього комп'ютера в домашній мережі (Wi-Fi), щоб відкрити сайт з телефону.
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("10.255.255.255", 1))  # дані не надсилаються, потрібна лише адреса інтерфейсу
        ip = probe.getsockname()[0]
        probe.close()
        return ip
    except OSError:
        return ""


if __name__ == "__main__":
    USERS.mkdir(parents=True, exist_ok=True)
    cleanup_uploads()
    port = int(os.environ.get("PORT", 8000))
    hosted = "PORT" in os.environ
    # Локально за замовчуванням (start.bat) сайт видно в домашній мережі: ПК і телефон.
    # Щоб бачити його тільки на цьому ПК: set HOST=127.0.0.1
    host = os.environ.get("HOST") or ("0.0.0.0" if hosted else "127.0.0.1")
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"Melia працює на цьому ПК:  http://localhost:{port}")
    if host == "0.0.0.0" and not hosted:
        ip = lan_address()
        if ip:
            print(f"З телефону (той самий Wi-Fi): http://{ip}:{port}")
    print("(щоб зупинити, закрий це вікно)")
    if not hosted and not os.environ.get("NO_BROWSER"):
        threading.Timer(0.5, webbrowser.open, [f"http://localhost:{port}"]).start()
    server.serve_forever()
