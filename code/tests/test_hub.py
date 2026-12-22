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
