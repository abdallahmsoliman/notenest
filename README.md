# NoteNest

[![Tests](https://github.com/EdroSoli/notenest/actions/workflows/tests.yml/badge.svg)](https://github.com/EdroSoli/notenest/actions/workflows/tests.yml)

**For students whose notes are lost in chat groups.**

![The home page of NoteNest](assets/courses.png)

**Status:** Working software, not hosted yet.

**Built with:** Python, Flask, SQLite, HTML, CSS

**My role:** This is my own project. I had the idea, designed it, built it and tested it.

A website where students share their own notes by course. A person checks every file first. Then other students can find it and download it.

## What you can do

- Find notes by course or by name
- Upload your own files
- Vote for the good ones and report the bad ones
- Check new files before they are published
- Choose a new password when you forgot the old one
- Use it in English or in Arabic

## Start it

You need Python 3.12 or newer. On Windows:

```
git clone https://github.com/EdroSoli/notenest.git
cd notenest/code
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
flask --app hub add-courses
flask --app hub run
```

Then open http://127.0.0.1:5000 in your browser.

New files wait for a moderator. To become one, create an account in the browser, then run:

```
flask --app hub make-moderator you@example.org
```

## Built on

This project stands on open source work. Thank you to the people who made it.

- [Flask](https://github.com/pallets/flask) (BSD licence): the web server.
- [ItsDangerous](https://github.com/pallets/itsdangerous) (BSD licence): signs the links for a new password, so nobody can change them.

The idea, the design and the rest of the code are mine.

## How I checked it

22 automatic tests pass. They follow a file from upload to download, and check who can see, publish and delete it.

To run the tests yourself:

```
pytest
```

## What is missing

It is not online yet. Before that it needs email confirmation and a virus scan.

<details>
<summary><b>More details</b></summary>

### How it works

- Every upload is reviewed before it is public, and the uploader confirms they may share it.
- File contents are checked against the extension, so a renamed program is refused.
- Files are stored under random names outside the web folder and always sent as downloads.
- Forms are protected against cross-site requests, passwords are hashed and repeated sign-in attempts are limited.
- The link for a new password is signed. It works for one hour and only once.

### Settings

Data is kept in the `instance` folder. Set `HUB_DATA` to move it. For a real server set `HUB_SECRET_KEY` and `HUB_HTTPS=1` and use a production WSGI server.

To send links for a new password, set `HUB_URL` (the address of the site), `HUB_MAIL_FROM`, `HUB_SMTP` (`server:587`), `HUB_SMTP_USER` and `HUB_SMTP_PASSWORD`. Without a mail server, a moderator can make a link:

```
flask --app hub reset-link you@example.org
```

### Tests in detail

The tests cover the full path from upload to download, plus who can see, publish and delete a file.

### Limits in detail

One server and a SQLite database. No email verification and no virus scan yet, so it needs those before a public launch.

### Files

| Path | Contents |
|---|---|
| `code/hub.py` | routes, database, upload checks and commands |
| `code/templates/` | pages |
| `code/static/` | styles, and the Arabic words in `arabic.js` |
| `code/tests/` | tests |
| `assets/` | screenshots |

</details>

<div dir="rtl">

## بالعربية

موقع يشارك فيه الطلاب ملاحظاتهم حسب المقرر. يراجع شخص كل ملف أولًا، ثم يجده الطلاب الآخرون وينزّلونه.

- ابحث عن الملاحظات حسب المقرر أو الاسم
- ارفع ملفاتك
- صوّت للجيد وأبلغ عن السيئ
- راجع الملفات الجديدة قبل نشرها
- اختر كلمة مرور جديدة إذا نسيت القديمة
- استخدمه بالإنجليزية أو بالعربية

</div>

## License

MIT, see [LICENSE](LICENSE).

Made by [Abdallah Soliman](https://edrosoli.github.io/) · [LinkedIn](https://www.linkedin.com/in/abdallah392)
