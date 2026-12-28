import io
import re
import zipfile

import pytest

import hub

PDF = b"%PDF-1.4 my own notes"


@pytest.fixture
def app(tmp_path):
    app = hub.create_app({"TESTING": True, "DATABASE": str(tmp_path / "t.db"), "UPLOADS": str(tmp_path / "files"), "SECRET_KEY": "test"})
    app.test_cli_runner().invoke(args=["add-courses"])
    return app


class Person:
    def __init__(self, app, name=None, moderator=False):
        self.client, self.app = app.test_client(), app
        if name:
            email = f"{name}@example.org"
            assert self.post("/register", name=name, email=email, password="long-enough-1").status_code == 302
            if moderator:
                assert "Done" in app.test_cli_runner().invoke(args=["make-moderator", email]).output

    def get(self, url):
        return self.client.get(url)

    def post(self, url, **data):
        self.client.get("/login")
        with self.client.session_transaction() as s:
            data["csrf"] = s["csrf"]
        return self.client.post(url, data=data, content_type="multipart/form-data")

    def upload(self, content=PDF, name="notes.pdf", **changes):
        form = {"course": "1", "title": "Truss notes", "kind": "Notes", "rights": "yes", "file": (io.BytesIO(content), name)} | changes
        return self.post("/upload", **{k: v for k, v in form.items() if v is not None})


def test_upload_review_publish_and_download(app):
    student, moderator, visitor = Person(app, "sara"), Person(app, "omar", True), Person(app)
    assert student.upload().status_code == 302
    assert b"Waiting for review" in student.get("/mine").data
    assert visitor.get("/material/1").status_code == 404
    assert b"Truss notes" not in visitor.get("/").data
    assert student.post("/material/1/publish").status_code == 403
    assert moderator.post("/material/1/publish").status_code == 302
    assert b"Truss notes" in visitor.get("/course/1").data
    assert visitor.get("/material/1/download").status_code == 302       # must sign in
    response = student.get("/material/1/download")
    assert response.data == PDF
    assert response.headers["Content-Disposition"].startswith("attachment")


@pytest.mark.parametrize("change,message", [
    ({"rights": None}, "allowed to share"), ({"name": "tool.exe"}, "not accepted"), ({"name": "page.html"}, "not accepted"),
    ({"content": b"MZ program", "name": "fake.pdf"}, "does not look like"), ({"content": b"", "name": "empty.txt"}, "empty"),
    ({"content": b"abc", "name": "fake.docx"}, "does not look like"), ({"course": "99"}, "Choose a course"), ({"title": "x"}, "title"),
])
def test_bad_uploads_are_refused_and_leave_nothing(app, change, message):
    response = Person(app, "sara").upload(**change)
    assert response.status_code == 400 and message in response.text
    import pathlib
    assert not list(pathlib.Path(app.config["UPLOADS"]).iterdir())


def test_zip_is_accepted_and_duplicate_refused(app):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("main.py", "print(1)")
    sara = Person(app, "sara")
    assert sara.upload(content=data.getvalue(), name="code.zip").status_code == 302
    assert "already been uploaded" in sara.upload(content=data.getvalue(), name="again.zip").text


def test_path_tricks_in_filenames(app):
    sara = Person(app, "sara")
    sara.upload(name="..\\..\\evil.pdf")
    assert 'filename=evil.pdf' in sara.get("/material/1/download").headers["Content-Disposition"]


def test_only_owner_or_moderator_deletes(app):
    sara, ali, omar = Person(app, "sara"), Person(app, "ali"), Person(app, "omar", True)
    sara.upload()
    omar.post("/material/1/publish")
    assert ali.post("/material/1/delete").status_code == 403
    assert sara.post("/material/1/delete").status_code == 302
    assert sara.get("/material/1").status_code == 404


def test_vote_toggles_and_report_reaches_moderator(app):
    sara, omar = Person(app, "sara"), Person(app, "omar", True)
    sara.upload()
    omar.post("/material/1/publish")
    sara.post("/material/1/helpful")
    assert "Remove my vote" in sara.get("/material/1").text
    sara.post("/material/1/helpful")
    assert "This helped me" in sara.get("/material/1").text
    sara.post("/material/1/report", reason="Copied from a book")
    assert "Copied from a book" in omar.get("/moderate").text
    assert sara.get("/moderate").status_code == 403


def test_forms_need_a_token(app):
    assert app.test_client().post("/login", data={"email": "a@b.c", "password": "x"}).status_code == 400


def test_login_limit_and_wrong_password(app):
    Person(app, "sara")
    visitor = Person(app)
    for _ in range(5):
        assert "Wrong email or password" in visitor.post("/login", email="sara@example.org", password="nope").text
    assert visitor.post("/login", email="sara@example.org", password="long-enough-1").status_code == 429


def test_text_is_escaped_and_search_wildcards_are_literal(app):
    sara, omar = Person(app, "sara"), Person(app, "omar", True)
    sara.upload(title="<script>alert(1)</script>")
    omar.post("/material/1/publish")
    page = sara.get("/").text
    assert "<script>alert" not in page and "&lt;script&gt;" in page
    assert "No file matches" in sara.get("/?q=%25").text


def test_password_is_hashed(app):
    Person(app, "sara")
    import sqlite3
    stored = sqlite3.connect(app.config["DATABASE"]).execute("SELECT password FROM user").fetchone()[0]
    assert "long-enough-1" not in stored and re.match(r"(scrypt|pbkdf2):", stored)


@pytest.fixture
def mail(app):
    sent = []
    app.config.update(SMTP="mail.example.org:587", MAIL_FROM="nest@example.org", SITE="https://nest.example.org", SEND=lambda to, subject, text: sent.append((to, text)))
    return sent


def link(mail):
    return re.search(r"https://nest\.example\.org(/reset/\S+)", mail[-1][1])[1]


def test_forgotten_password(app, mail):
    Person(app, "sara")
    visitor = Person(app)
    assert visitor.client.post("/forgot", data={"csrf": "wrong", "email": "sara@example.org"}).status_code == 400
    visitor.post("/forgot", email="SARA@example.org")
    assert mail[-1][0] == "sara@example.org"
    url = link(mail)
    assert b"at least 10" in visitor.post(url, password="short").data
    assert visitor.post(url, password="a-new-password-2").status_code == 302
    assert visitor.get("/mine").status_code == 200                              # signed in
    assert visitor.get(url).location.endswith("/forgot")                        # the link works only once
    other = Person(app)
    assert b"Wrong email" in other.post("/login", email="sara@example.org", password="long-enough-1").data
    assert other.post("/login", email="sara@example.org", password="a-new-password-2").status_code == 302


def test_forgot_says_the_same_for_unknown_emails(app, mail):
    Person(app, "sara")
    answers = []
    for email in ("sara@example.org", "nobody@example.org"):
        visitor = Person(app)
        visitor.post("/forgot", email=email)
        answers.append(re.sub(rb'value="[0-9a-f]{32}"', b"", visitor.get("/login").data))
    assert answers[0] == answers[1] and len(mail) == 2          # one to confirm the email, one for the password


def test_reset_links_cannot_be_changed_or_kept(app, mail, monkeypatch):
    Person(app, "sara")
    Person(app).client.post("/forgot", headers={"Host": "evil.example"})
    visitor = Person(app)
    visitor.post("/forgot", email="sara@example.org")
    url = link(mail)
    assert "evil" not in mail[-1][1] and visitor.get(url[:-2] + "xx").status_code == 302 and visitor.get("/reset/nonsense").status_code == 302 and visitor.get(url).status_code == 200
    monkeypatch.setattr(hub, "RESET_TIME", -1)
    assert visitor.get(url).status_code == 302


def test_too_many_requests_for_links(app, mail):
    visitor = Person(app)
    assert [visitor.post("/forgot", email="a@example.org").status_code for _ in range(6)][-1] == 429


def test_without_a_mail_server_a_moderator_can_make_the_link(app):
    person = Person(app, "sara")
    assert b"no mail server" in person.get("/forgot").data
    run = app.test_cli_runner().invoke
    url = run(args=["reset-link", "sara@example.org"]).output.strip()
    assert person.get(url[url.index("/reset"):]).status_code == 200 and "No account" in run(args=["reset-link", "x@example.org"]).output


def test_email_must_be_confirmed_before_the_first_upload(app, mail):
    sara = Person(app, "sara")
    url = re.search(r"https://nest\.example\.org(/confirm/\S+)", mail[-1][1])[1]
    assert sara.upload().location.endswith("/mine") and "not confirmed" in sara.get("/mine").text
    assert Person(app).get(url[:-2] + "xx").status_code == 302 and "not confirmed" in sara.get("/mine").text
    sara.get(url)
    assert "not confirmed" not in sara.get("/mine").text
    sara.upload()
    assert "Waiting for review" in sara.get("/mine").text


def test_a_password_link_cannot_confirm_an_email(app, mail):
    Person(app, "sara")
    confirm = re.search(r"/confirm/(\S+)", mail[-1][1])[1]
    visitor = Person(app)
    visitor.post("/forgot", email="sara@example.org")
    assert "old or not right" in visitor.client.get("/confirm/" + link(mail).split("/")[-1], follow_redirects=True).text
    assert visitor.get("/reset/" + confirm).location.endswith("/forgot")


def test_new_link_has_a_limit(app, mail):
    sara = Person(app, "sara")
    assert [sara.post("/confirm").status_code for _ in range(4)] == [302, 302, 302, 429]


def test_send_back_answer_and_publish(app):
    sara, ali, omar = Person(app, "sara"), Person(app, "ali"), Person(app, "omar", True)
    sara.upload()
    assert ali.post("/material/1/return", reason="no").status_code == 403
    omar.post("/material/1/return", reason="Is this your own drawing?")
    assert "Is this your own drawing?" in sara.get("/material/1").text and "Truss notes" not in omar.get("/moderate").text.split("Reports")[0]
    assert ali.post("/material/1/reply", reply="mine").status_code == 404
    sara.post("/material/1/reply", reply="Yes, I drew it")
    assert "Truss notes" in omar.get("/moderate").text.split("Reports")[0] and "Yes, I drew it" in omar.get("/material/1").text
    omar.post("/material/1/publish")
    page = ali.get("/material/1").text
    assert "drawing?" not in page and "I drew it" not in page
    log = omar.get("/moderate").text.split("What was decided")[1]
    assert "Sent back" in log and "Published" in log


def test_public_file_can_be_taken_back(app):
    sara, omar, visitor = Person(app, "sara"), Person(app, "omar", True), Person(app)
    sara.upload()
    omar.post("/material/1/publish")
    omar.post("/material/1/return", reason="The professor asked")
    assert visitor.get("/material/1").status_code == 404 and sara.get("/material/1").status_code == 200


def test_author_without_account_can_ask_to_remove(app):
    author, omar = Person(app), Person(app, "omar", True)
    form = {"name": "Prof <b>X</b>", "email": "x@example.org", "page": "Truss notes", "reason": "These are my slides"}
    assert "four boxes" in author.post("/remove", **(form | {"reason": ""})).text
    assert author.post("/remove", **form).status_code == 302
    page = omar.get("/moderate").text
    assert "These are my slides" in page and "<b>X</b>" not in page and "Review (1)" in page
    omar.post("/claim/1/close")
    assert "No open requests" in omar.get("/moderate").text
    assert [author.post("/remove", **form).status_code for _ in range(5)][-1] == 429


def test_virus_check(app, tmp_path):
    import sys
    scanner = tmp_path / "scan.py"
    scanner.write_text("import sys; sys.exit(b'EICAR' in open(sys.argv[1], 'rb').read())")
    app.config["SCAN"] = f"{sys.executable} {scanner}"
    sara = Person(app, "sara")
    assert "virus check" in sara.upload(content=PDF + b" EICAR").text and sara.upload().status_code == 302
    app.config["SCAN"] = "a-scanner-that-is-not-there"
    assert "virus check" in sara.upload(content=PDF + b" 2").text          # a broken scanner lets nothing pass


def test_year_and_daily_limit(app, monkeypatch):
    sara = Person(app, "sara")
    assert "four numbers" in sara.upload(year="26").text
    sara.upload(year="2026")
    assert "2026" in sara.get("/material/1").text
    monkeypatch.setattr(hub, "UPLOADS_A_DAY", 1)
    assert "Come back tomorrow" in sara.upload(content=PDF + b"x").text


def test_old_database_is_upgraded(tmp_path):
    import sqlite3
    old = sqlite3.connect(tmp_path / "old.db")
    old.executescript(hub.SCHEMA)
    old.execute("INSERT INTO user (name, email, password) VALUES ('sara', 'sara@example.org', 'x')")
    old.commit()
    old.close()
    for _ in range(2):
        app = hub.create_app({"TESTING": True, "DATABASE": str(tmp_path / "old.db"), "UPLOADS": str(tmp_path / "f"), "SECRET_KEY": "k"})
    with app.app_context():
        assert hub.db().execute("SELECT confirmed FROM user").fetchone()[0] == 1


def test_rules_are_open_for_everybody(app):
    assert "You cannot share" in Person(app).get("/rules").text


def test_read_inside_the_page(app):
    sara, omar, visitor = Person(app, "sara"), Person(app, "omar", True), Person(app)
    sara.upload()
    sara.upload(content=b"print('<script>alert(1)</script>')", name="code.py", title="Some code")
    with zipfile.ZipFile(box := io.BytesIO(), "w") as z:
        z.writestr("a.txt", "x")
    sara.upload(content=box.getvalue(), name="all.zip", title="A zip")
    assert visitor.get("/material/1/read").status_code == 302 and Person(app, "ali").get("/material/1/read").status_code == 404   # not public yet
    assert "Read it here" in omar.get("/material/1").text
    for n in (1, 2, 3):
        omar.post(f"/material/{n}/publish")
    pdf, code = sara.get("/material/1/read"), sara.get("/material/2/read")
    assert pdf.data == PDF and pdf.headers["Content-Type"] == "application/pdf" and not pdf.headers["Content-Disposition"].startswith("attachment")
    assert "frame-ancestors 'self'" in pdf.headers["Content-Security-Policy"] and pdf.headers["X-Content-Type-Options"] == "nosniff"
    assert code.headers["Content-Type"].startswith("text/plain") and "sandbox" in code.headers["Content-Security-Policy"]
    assert sara.get("/material/3/read").status_code == 404 and "Read it here" not in sara.get("/material/3").text
    assert "frame-ancestors 'none'" in sara.get("/material/1").headers["Content-Security-Policy"]
    assert "Sign in to read it here" in visitor.get("/material/1").text and visitor.get("/material/1/read").status_code == 302
