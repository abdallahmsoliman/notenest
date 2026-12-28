"""NoteNest: share study material by course, with review before publishing."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import shlex
import smtplib
import sqlite3
import subprocess
import time
import uuid
import zipfile
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

import click
from flask import Flask, abort, current_app, flash, g, redirect, render_template, request, send_file, session, url_for
from itsdangerous import BadSignature, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

KINDS = ("Notes", "Summary", "Exercise solution", "Past project", "Code", "Other")
EXTENSIONS = {"pdf", "png", "jpg", "jpeg", "docx", "pptx", "xlsx", "zip", "txt", "md", "csv", "py", "m", "ipynb", "c", "cpp", "h", "ino"}
# What a browser can show by itself. Code and notes are always plain text, so nothing in them can run.
SHOWN = {"pdf": "application/pdf", "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg"} | dict.fromkeys(("txt", "md", "csv", "py", "m", "c", "cpp", "h", "ino"), "text/plain; charset=utf-8")
OFFICE = {"docx": "word/", "pptx": "ppt/", "xlsx": "xl/"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS user (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password TEXT NOT NULL, moderator INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS course (
  id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE COLLATE NOCASE, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS material (
  id INTEGER PRIMARY KEY, course_id INTEGER NOT NULL REFERENCES course(id), user_id INTEGER NOT NULL REFERENCES user(id),
  title TEXT NOT NULL, kind TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', filename TEXT NOT NULL,
  stored TEXT NOT NULL UNIQUE, size INTEGER NOT NULL, sha256 TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'published')),
  created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, downloads INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS helpful (
  user_id INTEGER NOT NULL REFERENCES user(id), material_id INTEGER NOT NULL REFERENCES material(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, material_id));
CREATE TABLE IF NOT EXISTS report (
  id INTEGER PRIMARY KEY, material_id INTEGER NOT NULL REFERENCES material(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES user(id), reason TEXT NOT NULL, UNIQUE (material_id, user_id));
CREATE TABLE IF NOT EXISTS claim (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, page TEXT NOT NULL, reason TEXT NOT NULL, created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS decision (
  id INTEGER PRIMARY KEY, moderator TEXT NOT NULL, what TEXT NOT NULL, title TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
"""
# Columns that came later. An older database gets them at the next start. People who are already there count as confirmed.
NEW_COLUMNS = (("user", "confirmed", "INTEGER NOT NULL DEFAULT 1"), ("material", "year", "TEXT NOT NULL DEFAULT ''"),
               ("material", "returned", "TEXT NOT NULL DEFAULT ''"), ("material", "reply", "TEXT NOT NULL DEFAULT ''"))
UPLOADS_A_DAY = 20


def upgrade(connection: sqlite3.Connection) -> None:
    connection.executescript(SCHEMA)
    for table, column, kind in NEW_COLUMNS:
        if column not in {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}:
            connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
    connection.commit()


def virus_found(path: Path, command: str) -> bool:
    """Run the scanner from HUB_SCAN, for example `clamdscan --no-summary --fdpass`. Its answer 0 means clean.

    Every other answer, also a broken or slow scanner, stops the file: it is better to refuse one than to let one pass.
    """
    if not command:
        return False
    try:
        return subprocess.run([*shlex.split(command, posix=os.name != "nt"), str(path)], capture_output=True, timeout=120).returncode != 0
    except (OSError, subprocess.SubprocessError):
        return True


def db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def content_matches(path: Path, extension: str) -> bool:
    """Check that the bytes fit the extension, so a renamed program is refused."""
    with path.open("rb") as f:
        head = f.read(8192)
    if extension == "pdf":
        return head.startswith(b"%PDF-")
    if extension == "png":
        return head.startswith(b"\x89PNG\r\n\x1a\n")
    if extension in ("jpg", "jpeg"):
        return head.startswith(b"\xff\xd8\xff")
    if extension == "zip" or extension in OFFICE:
        try:
            with zipfile.ZipFile(path) as z:
                return extension == "zip" or any(n.startswith(OFFICE[extension]) for n in z.namelist())
        except zipfile.BadZipFile:
            return False
    return b"\x00" not in head


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Sign in to do that.")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def moderator_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if not g.user["moderator"]:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


RESET_TIME = 3600


def reset_token(row) -> str:
    """A signed link that works for one hour and only once: it holds a part of the old password hash, which changes after use."""
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="reset-password").dumps([row["id"], hashlib.sha256(row["password"].encode()).hexdigest()[:20]])


def reset_user(token: str):
    try:
        user_id, mark = URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="reset-password").loads(token, max_age=RESET_TIME)
    except (BadSignature, ValueError, TypeError):
        return None
    row = db().execute("SELECT * FROM user WHERE id = ?", (user_id,)).fetchone()
    return row if row and hmac.compare_digest(mark, hashlib.sha256(row["password"].encode()).hexdigest()[:20]) else None


def confirm_token(row) -> str:
    """A signed link that says: this email is really yours. It works for one day."""
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="confirm-email").dumps([row["id"], row["email"]])


def confirm_user(token: str):
    try:
        user_id, email = URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="confirm-email").loads(token, max_age=86400)
    except (BadSignature, ValueError, TypeError):
        return None
    return db().execute("SELECT * FROM user WHERE id = ? AND email = ?", (user_id, email)).fetchone()


def send_mail(to: str, subject: str, text: str) -> None:
    """Send with the mail server from HUB_SMTP (host:port), HUB_SMTP_USER and HUB_SMTP_PASSWORD."""
    host, _, port = current_app.config["SMTP"].partition(":")
    mail = EmailMessage()
    mail["From"], mail["To"], mail["Subject"] = current_app.config["MAIL_FROM"], to, subject
    mail.set_content(text)
    with smtplib.SMTP(host, int(port or 587), timeout=20) as server:
        server.starttls()
        if os.environ.get("HUB_SMTP_USER"):
            server.login(os.environ["HUB_SMTP_USER"], os.environ.get("HUB_SMTP_PASSWORD", ""))
        server.send_message(mail)


def create_app(config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_path=os.environ.get("HUB_DATA") or None)
    data = Path(app.instance_path)
    app.config.update(DATABASE=str(data / "hub.db"), UPLOADS=str(data / "uploads"), MAX_CONTENT_LENGTH=25 * 1024 * 1024,
                      SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SECURE=os.environ.get("HUB_HTTPS") == "1", SECRET_KEY=os.environ.get("HUB_SECRET_KEY"),
                      SMTP=os.environ.get("HUB_SMTP", ""), MAIL_FROM=os.environ.get("HUB_MAIL_FROM", ""), SITE=os.environ.get("HUB_URL", "").rstrip("/"), SEND=send_mail, SCAN=os.environ.get("HUB_SCAN", ""))
    app.config.update(config or {})
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    Path(app.config["UPLOADS"]).mkdir(parents=True, exist_ok=True)
    if not app.config["SECRET_KEY"]:
        key = Path(app.config["DATABASE"]).with_name("secret_key")
        if not key.exists():
            key.write_text(secrets.token_hex(32))
        app.config["SECRET_KEY"] = key.read_text()
    with app.app_context():
        upgrade(db())
        g.pop("db").close()
    failures: dict[str, list[float]] = {}       # sign-in attempts, kept in memory for one process
    dummy = generate_password_hash(secrets.token_hex(8))

    @app.teardown_appcontext
    def close(_error):
        if "db" in g:
            g.pop("db").close()

    @app.before_request
    def prepare():
        g.user = db().execute("SELECT * FROM user WHERE id = ?", (session.get("user_id"),)).fetchone()
        session.setdefault("csrf", secrets.token_hex(16))
        if request.method == "POST" and not hmac.compare_digest(session["csrf"].encode(), request.form.get("csrf", "").encode()):
            abort(400, "The form expired. Go back, reload the page and try again.")

    @app.after_request
    def headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers.setdefault("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        return response

    @app.template_filter("filesize")
    def filesize(n):
        return f"{n / 1048576:.1f} MB" if n >= 1048576 else f"{max(1, round(n / 1024))} KB"

    @app.context_processor
    def shared():
        waiting = 0
        if g.get("user") and g.user["moderator"]:
            waiting = db().execute("SELECT (SELECT COUNT(*) FROM material WHERE status = 'pending' AND (returned = '' OR reply != '')) + (SELECT COUNT(*) FROM report) + (SELECT COUNT(*) FROM claim)").fetchone()[0]
        return {"scan": bool(app.config["SCAN"]), "unconfirmed": bool(g.get("user") and mail_ready() and not g.user["confirmed"]), "user": g.get("user"), "csrf": session.get("csrf", ""), "waiting": waiting}

    def error_page(error):
        return render_template("error.html", error=error), error.code
    for code in (400, 403, 404, 413, 429):
        app.register_error_handler(code, error_page)

    def find_material(material_id):
        row = db().execute("SELECT m.*, c.code, c.name AS course, u.name AS author FROM material m JOIN course c ON c.id = m.course_id "
                           "JOIN user u ON u.id = m.user_id WHERE m.id = ?", (material_id,)).fetchone()
        own = row and g.user and (g.user["moderator"] or g.user["id"] == row["user_id"])
        if row is None or (row["status"] != "published" and not own):
            abort(404)
        return row

    def mail_ready():
        return bool(app.config["SMTP"] and app.config["MAIL_FROM"] and app.config["SITE"])

    def mail(to, subject, text):
        try:
            app.config["SEND"](to, subject, text)
        except (OSError, smtplib.SMTPException) as problem:
            app.logger.error("The mail was not sent: %s", problem)

    def ask_to_confirm(row):
        link = app.config["SITE"] + url_for("confirm", token=confirm_token(row))
        mail(row["email"], "Confirm your email for NoteNest", f"Hello {row['name']},\n\nopen this link to confirm your email. It works for one day.\n\n{link}\n\nYou did not make an account? Then do nothing.\n")

    def slow_down(key, most=5):
        """At most `most` tries in 15 minutes."""
        now = time.time()
        recent = [t for t in failures.get(key, []) if now - t < 900]
        if len(recent) >= most:
            abort(429, "Too many attempts. Wait 15 minutes and try again.")
        failures[key] = recent + [now]

    def decided(what, title, reason=""):
        """Every decision of a moderator stays in the log, also when the file is gone."""
        db().execute("INSERT INTO decision (moderator, what, title, reason) VALUES (?, ?, ?, ?)", (g.user["name"], what, title, reason))

    # --- browsing ---

    @app.get("/")
    def index():
        q = request.args.get("q", "").strip()[:100]
        like = "%" + re.sub(r"([\\%_])", r"\\\1", q) + "%"
        courses = db().execute("SELECT c.*, COUNT(m.id) AS n FROM course c LEFT JOIN material m ON m.course_id = c.id AND m.status = 'published' "
                               "WHERE c.name LIKE ? ESCAPE '\\' OR c.code LIKE ? ESCAPE '\\' GROUP BY c.id ORDER BY c.name", (like, like)).fetchall()
        found = db().execute("SELECT m.*, c.code FROM material m JOIN course c ON c.id = m.course_id WHERE m.status = 'published' "
                             "AND (m.title LIKE ? ESCAPE '\\' OR m.description LIKE ? ESCAPE '\\') ORDER BY m.id DESC LIMIT 12", (like, like)).fetchall()
        return render_template("index.html", courses=courses, materials=found, q=q)

    @app.get("/course/<int:course_id>")
    def course(course_id):
        row = db().execute("SELECT * FROM course WHERE id = ?", (course_id,)).fetchone() or abort(404)
        kind = request.args.get("kind", "")
        materials = db().execute("SELECT m.*, u.name AS author, (SELECT COUNT(*) FROM helpful h WHERE h.material_id = m.id) AS votes FROM material m "
                                 "JOIN user u ON u.id = m.user_id WHERE m.course_id = ? AND m.status = 'published' AND (? = '' OR m.kind = ?) "
                                 "ORDER BY votes DESC, m.id DESC", (course_id, kind, kind)).fetchall()
        return render_template("course.html", course=row, materials=materials, kinds=KINDS, kind=kind)

    @app.get("/material/<int:material_id>")
    def material(material_id):
        row = find_material(material_id)
        votes = db().execute("SELECT COUNT(*) FROM helpful WHERE material_id = ?", (material_id,)).fetchone()[0]
        voted = g.user and db().execute("SELECT 1 FROM helpful WHERE material_id = ? AND user_id = ?", (material_id, g.user["id"])).fetchone()
        return render_template("material.html", m=row, votes=votes, voted=voted, shown=SHOWN.get(row["filename"].rsplit(".", 1)[-1].lower(), ""))

    @app.get("/material/<int:material_id>/download")
    @login_required
    def download(material_id):
        row = find_material(material_id)
        path = Path(app.config["UPLOADS"]) / row["stored"]
        if not path.is_file():
            abort(404)
        db().execute("UPDATE material SET downloads = downloads + 1 WHERE id = ?", (material_id,))
        db().commit()
        return send_file(path, as_attachment=True, download_name=row["filename"], mimetype="application/octet-stream")

    @app.get("/material/<int:material_id>/read")
    @login_required
    def read(material_id):
        """The file inside the page. Only this site may frame it, and only types that a browser shows by itself."""
        row = find_material(material_id)
        kind, path = SHOWN.get(row["filename"].rsplit(".", 1)[-1].lower()), Path(app.config["UPLOADS"]) / row["stored"]
        if not kind or not path.is_file():
            abort(404)
        response = send_file(path, mimetype=kind.split(";")[0], download_name=row["filename"])
        response.headers["Content-Type"] = kind
        response.headers["Content-Security-Policy"] = "frame-ancestors 'self'" + ("" if kind == "application/pdf" else "; default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; sandbox")
        return response

    # --- contributing ---

    @app.route("/upload", methods=("GET", "POST"))
    @login_required
    def upload():
        if mail_ready() and not g.user["confirmed"]:
            flash("First confirm your email. The link is in your inbox.")
            return redirect(url_for("mine"))
        courses = db().execute("SELECT * FROM course ORDER BY name").fetchall()
        if request.method == "GET":
            return render_template("upload.html", courses=courses, kinds=KINDS, extensions=sorted(EXTENSIONS))
        form, file = request.form, request.files.get("file")
        title, description, year = form.get("title", "").strip(), form.get("description", "").strip(), form.get("year", "").strip()
        today = db().execute("SELECT COUNT(*) FROM material WHERE user_id = ? AND created > datetime('now', '-1 day')", (g.user["id"],)).fetchone()[0]
        name = re.sub(r"[^\w .()\-]", "_", Path((file.filename if file else "").replace("\\", "/")).name)[-120:].strip(" .")
        extension = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        chosen = db().execute("SELECT id FROM course WHERE id = ?", (form.get("course", type=int),)).fetchone()
        error = (f"You can upload {UPLOADS_A_DAY} files a day. Come back tomorrow." if today >= UPLOADS_A_DAY else "Choose a course." if not chosen else "Write a title of 3 to 120 characters." if not 3 <= len(title) <= 120
                 else "Keep the description under 1000 characters." if len(description) > 1000
                 else "Write the year as four numbers, for example 2026." if year and not re.fullmatch(r"(19|20)\d\d", year)
                 else "Choose what kind of material this is." if form.get("kind") not in KINDS
                 else "Confirm that you are allowed to share this file." if form.get("rights") != "yes"
                 else "Choose a file." if not name else f"Files of type .{extension} are not accepted." if extension not in EXTENSIONS else None)
        stored = uuid.uuid4().hex
        path = Path(app.config["UPLOADS"]) / stored
        if not error:
            file.save(path)
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            error = ("The file is empty." if path.stat().st_size == 0
                     else f"This does not look like a real .{extension} file." if not content_matches(path, extension)
                     else "The virus check stopped this file." if virus_found(path, app.config["SCAN"]) else None)
            if not error:
                try:
                    db().execute("INSERT INTO material (course_id, user_id, title, kind, description, year, filename, stored, size, sha256) VALUES (?,?,?,?,?,?,?,?,?,?)",
                                 (chosen["id"], g.user["id"], title, form["kind"], description, year, name, stored, path.stat().st_size, digest))
                    db().commit()
                except sqlite3.IntegrityError:
                    error = "This exact file has already been uploaded."
        if error:
            path.unlink(missing_ok=True)
            flash(error)
            return render_template("upload.html", courses=courses, kinds=KINDS, extensions=sorted(EXTENSIONS)), 400
        flash("Thank you. A moderator will check the file before it is published.")
        return redirect(url_for("mine"))

    @app.get("/mine")
    @login_required
    def mine():
        rows = db().execute("SELECT m.*, c.code FROM material m JOIN course c ON c.id = m.course_id WHERE m.user_id = ? ORDER BY m.id DESC", (g.user["id"],)).fetchall()
        return render_template("mine.html", materials=rows)

    @app.post("/material/<int:material_id>/helpful")
    @login_required
    def helpful(material_id):
        find_material(material_id)
        if not db().execute("DELETE FROM helpful WHERE user_id = ? AND material_id = ?", (g.user["id"], material_id)).rowcount:
            db().execute("INSERT INTO helpful VALUES (?, ?)", (g.user["id"], material_id))
        db().commit()
        return redirect(url_for("material", material_id=material_id))

    @app.post("/material/<int:material_id>/report")
    @login_required
    def report(material_id):
        find_material(material_id)
        reason = request.form.get("reason", "").strip()[:500]
        if not reason:
            flash("Write what is wrong with this file.")
        else:
            db().execute("INSERT INTO report (material_id, user_id, reason) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET reason = excluded.reason",
                         (material_id, g.user["id"], reason))
            db().commit()
            flash("Report sent to the moderators.")
        return redirect(url_for("material", material_id=material_id))

    @app.post("/material/<int:material_id>/delete")
    @login_required
    def delete(material_id):
        row = find_material(material_id)
        if not (g.user["moderator"] or g.user["id"] == row["user_id"]):
            abort(403)
        if g.user["id"] != row["user_id"]:
            decided("Deleted", row["title"], request.form.get("reason", "").strip()[:500])
        db().execute("DELETE FROM material WHERE id = ?", (material_id,))
        db().commit()
        (Path(app.config["UPLOADS"]) / row["stored"]).unlink(missing_ok=True)
        flash(f"Deleted “{row['title']}”.")
        return redirect(url_for("moderate" if g.user["moderator"] else "mine"))

    # --- moderating ---

    @app.get("/moderate")
    @moderator_required
    def moderate():
        pending = db().execute("SELECT m.*, c.code, u.name AS author FROM material m JOIN course c ON c.id = m.course_id JOIN user u ON u.id = m.user_id "
                               "WHERE m.status = 'pending' AND (m.returned = '' OR m.reply != '') ORDER BY m.id").fetchall()
        claims = db().execute("SELECT * FROM claim ORDER BY id").fetchall()
        log = db().execute("SELECT * FROM decision ORDER BY id DESC LIMIT 30").fetchall()
        reports = db().execute("SELECT r.*, m.title, u.name AS reporter FROM report r JOIN material m ON m.id = r.material_id JOIN user u ON u.id = r.user_id ORDER BY r.id").fetchall()
        return render_template("moderate.html", pending=pending, reports=reports, claims=claims, log=log)

    @app.post("/material/<int:material_id>/publish")
    @moderator_required
    def publish(material_id):
        row = find_material(material_id)
        db().execute("UPDATE material SET status = 'published', returned = '', reply = '' WHERE id = ?", (material_id,))
        decided("Published", row["title"])
        db().commit()
        flash("Published.")
        return redirect(url_for("moderate"))

    @app.post("/material/<int:material_id>/return")
    @moderator_required
    def send_back(material_id):
        """Not published, with a reason. The student can answer, and then it is looked at again."""
        row, reason = find_material(material_id), request.form.get("reason", "").strip()[:500]
        if not reason:
            flash("Write the reason, so that the student can understand it.")
            return redirect(url_for("material", material_id=material_id))
        db().execute("UPDATE material SET status = 'pending', returned = ?, reply = '' WHERE id = ?", (reason, material_id))
        db().execute("DELETE FROM report WHERE material_id = ?", (material_id,))
        decided("Sent back", row["title"], reason)
        db().commit()
        flash("Sent back to the student.")
        return redirect(url_for("moderate"))

    @app.post("/material/<int:material_id>/reply")
    @login_required
    def reply(material_id):
        row, text = find_material(material_id), request.form.get("reply", "").strip()[:500]
        if g.user["id"] != row["user_id"] or not row["returned"]:
            abort(403)
        if text:
            db().execute("UPDATE material SET reply = ? WHERE id = ?", (text, material_id))
            db().commit()
            flash("Thank you. A moderator will look at it again.")
        return redirect(url_for("material", material_id=material_id))

    # --- the rules, and a way for authors without an account ---

    @app.get("/rules")
    def rules():
        return render_template("rules.html")

    @app.route("/remove", methods=("GET", "POST"))
    def remove():
        if request.method == "POST":
            form = {k: request.form.get(k, "").strip() for k in ("name", "email", "page", "reason")}
            error = ("Fill in all four boxes." if not all(form.values()) else "Enter a valid email address." if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", form["email"])
                     else "Keep the text shorter." if len(form["reason"]) > 1000 or max(len(form[k]) for k in ("name", "email", "page")) > 200 else None)
            if not error:
                slow_down(f"claim|{request.remote_addr}")
                db().execute("INSERT INTO claim (name, email, page, reason) VALUES (:name, :email, :page, :reason)", form)
                db().commit()
                flash("Thank you. A moderator will read it and write to you.")
                return redirect(url_for("rules"))
            flash(error)
        return render_template("remove.html")

    @app.post("/claim/<int:claim_id>/close")
    @moderator_required
    def close_claim(claim_id):
        row = db().execute("SELECT * FROM claim WHERE id = ?", (claim_id,)).fetchone() or abort(404)
        db().execute("DELETE FROM claim WHERE id = ?", (claim_id,))
        decided("Answered a request", row["page"], row["reason"][:200])
        db().commit()
        return redirect(url_for("moderate"))

    @app.post("/report/<int:report_id>/dismiss")
    @moderator_required
    def dismiss(report_id):
        row = db().execute("SELECT r.reason, m.title FROM report r JOIN material m ON m.id = r.material_id WHERE r.id = ?", (report_id,)).fetchone() or abort(404)
        db().execute("DELETE FROM report WHERE id = ?", (report_id,))
        decided("Dismissed a report", row["title"], row["reason"])
        db().commit()
        return redirect(url_for("moderate"))

    @app.post("/course")
    @moderator_required
    def add_course():
        code, name = request.form.get("code", "").strip(), request.form.get("name", "").strip()
        if not (1 <= len(code) <= 20 and 3 <= len(name) <= 120):
            flash("A course needs a short code and a name.")
        else:
            try:
                db().execute("INSERT INTO course (code, name) VALUES (?, ?)", (code, name))
                db().commit()
                flash(f"Added {name}.")
            except sqlite3.IntegrityError:
                flash("That course code already exists.")
        return redirect(url_for("moderate"))

    # --- accounts ---

    def sign_in(user_id):
        session.clear()
        session["user_id"] = user_id

    @app.route("/register", methods=("GET", "POST"))
    def register():
        if request.method == "POST":
            name, email, password = (request.form.get(k, "") for k in ("name", "email", "password"))
            name, email = name.strip(), email.strip()
            error = ("Write your name, up to 60 characters." if not 1 <= len(name) <= 60 else "Enter a valid email address." if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
                     else "Use a password of at least 10 characters." if len(password) < 10 else None)
            if not error:
                try:
                    cursor = db().execute("INSERT INTO user (name, email, password, confirmed) VALUES (?, ?, ?, ?)", (name, email, generate_password_hash(password), 0 if mail_ready() else 1))
                    db().commit()
                    sign_in(cursor.lastrowid)
                    if mail_ready():
                        ask_to_confirm({"id": cursor.lastrowid, "name": name, "email": email})
                        flash("Welcome. Open the link in your email, and then you can upload files.")
                    return redirect(url_for("index"))
                except sqlite3.IntegrityError:
                    error = "That email already has an account."
            flash(error)
        return render_template("account.html", new=True)

    @app.route("/confirm/<token>")
    def confirm(token):
        row = confirm_user(token)
        if row:
            db().execute("UPDATE user SET confirmed = 1 WHERE id = ?", (row["id"],))
            db().commit()
        flash("Your email is confirmed." if row else "This link is old or not right. Ask for a new one on the page My files.")
        return redirect(url_for("mine" if g.user else "login"))

    @app.post("/confirm")
    @login_required
    def confirm_again():
        if mail_ready() and not g.user["confirmed"]:
            slow_down(f"confirm|{g.user['id']}", 3)
            ask_to_confirm(g.user)
            flash("A new link is on its way.")
        return redirect(url_for("mine"))

    @app.route("/login", methods=("GET", "POST"))
    def login():
        if request.method == "POST":
            email, now = request.form.get("email", "").strip().lower(), time.time()
            key = f"{request.remote_addr}|{email}"
            recent = [t for t in failures.get(key, []) if now - t < 900]
            if len(recent) >= 5:
                abort(429, "Too many attempts. Wait 15 minutes and try again.")
            row = db().execute("SELECT * FROM user WHERE email = ?", (email,)).fetchone()
            if check_password_hash(row["password"] if row else dummy, request.form.get("password", "")) and row:
                failures.pop(key, None)
                sign_in(row["id"])
                return redirect(url_for("index"))
            failures[key] = recent + [now]
            flash("Wrong email or password.")
        return render_template("account.html", new=False)

    @app.route("/forgot", methods=("GET", "POST"))
    def forgot():
        ready = mail_ready()
        if request.method == "POST" and ready:
            email = request.form.get("email", "").strip().lower()
            slow_down(f"forgot|{request.remote_addr}")
            row = db().execute("SELECT * FROM user WHERE email = ?", (email,)).fetchone()
            if row:
                # The address of the site comes from the settings, never from the request, so nobody can send a link to a false site.
                link = app.config["SITE"] + url_for("reset", token=reset_token(row))
                mail(row["email"], "Your new NoteNest password", f"Hello {row['name']},\n\nopen this link to choose a new password. It works for one hour, and only once.\n\n{link}\n\nYou did not ask for it? Then do nothing.\n")
            flash("If this email has an account, a link is on its way.")       # the same answer for everybody, so nobody can test emails
            return redirect(url_for("login"))
        return render_template("forgot.html", ready=ready)

    @app.route("/reset/<token>", methods=("GET", "POST"))
    def reset(token):
        row = reset_user(token)
        if not row:
            flash("This link is old or was already used. Ask for a new one.")
            return redirect(url_for("forgot"))
        if request.method == "POST":
            password = request.form.get("password", "")
            if len(password) >= 10:
                db().execute("UPDATE user SET password = ? WHERE id = ?", (generate_password_hash(password), row["id"]))
                db().commit()
                sign_in(row["id"])
                flash("You have a new password.")
                return redirect(url_for("index"))
            flash("Use a password of at least 10 characters.")
        return render_template("reset.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"))

    # --- commands ---

    @app.cli.command("make-moderator")
    @click.argument("email")
    def make_moderator(email):
        """Give an existing account moderator rights."""
        changed = db().execute("UPDATE user SET moderator = 1 WHERE email = ?", (email,)).rowcount
        db().commit()
        click.echo("Done." if changed else "No account has that email. Register first.")

    @app.cli.command("reset-link")
    @click.argument("email")
    def reset_link(email):
        """Make a password link by hand, when the site has no mail server."""
        row = db().execute("SELECT * FROM user WHERE email = ?", (email,)).fetchone()
        with app.test_request_context():
            click.echo((app.config["SITE"] or "http://127.0.0.1:5000") + url_for("reset", token=reset_token(row)) if row else "No account has that email.")

    @app.cli.command("add-courses")
    def add_courses():
        """Add a starting list of course names."""
        rows = [("STAT", "Statics"), ("DYN", "Dynamics"), ("AMD", "Advanced Machine Design"), ("AMP", "Advanced Manufacturing Processes"),
                ("ODE", "Differential Equations"), ("CTRL", "Feedback Control Systems")]
        db().executemany("INSERT OR IGNORE INTO course (code, name) VALUES (?, ?)", rows)
        db().commit()
        click.echo("Courses added.")

    return app
