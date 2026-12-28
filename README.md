# NoteNest

[![Tests](https://github.com/abdallahmsoliman/notenest/actions/workflows/tests.yml/badge.svg)](https://github.com/abdallahmsoliman/notenest/actions/workflows/tests.yml)

**For students whose notes are lost in chat groups.**

![The home page of NoteNest](assets/courses.png)

**Status:** Working software, not hosted yet.

**Built with:** Python, Flask, SQLite, HTML, CSS

**My role:** This is my own project. I had the idea, designed it, built it and tested it.

A website where students share their own notes by course. A person checks every file first. Then other students can find it and download it.

## What you can do

- Find notes by course or by name
- Read PDF files, pictures and code inside the page
- Upload your own files
- Vote for the good ones and report the bad ones
- Check new files before they are published
- Choose a new password when you forgot the old one
- Read why a file was sent back, and answer
- Ask to remove a file, also without an account
- Use it in English or in Arabic

## Start it

You need Python 3.12 or newer. On Windows:

```
git clone https://github.com/abdallahmsoliman/notenest.git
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

## In this repository

| Folder | What is inside |
|---|---|
| [code](code/) | The app |
| [tests](tests/) | The automatic tests |
| [assets](assets/) | The pictures |

## Built on

This project stands on open source work. Thank you to the people who made it.

- [Flask](https://github.com/pallets/flask) (BSD licence): the web server.
- [ItsDangerous](https://github.com/pallets/itsdangerous) (BSD licence): signs the links for a new password, so nobody can change them.

The idea, the design and the rest of the code are mine.

## How I checked it

33 automatic tests pass. They follow a file from upload to download, and check who can see, publish, send back and delete it, the email links and the virus check.

To run the tests yourself, go back to the main folder:

```
cd ..
pytest tests
```

## What is missing

It is not online yet. It needs a server with a mail account and a virus scanner, and a person who reads new files and reports every week. The virus check was tested with a small test program, not with a real scanner yet.

<details>
<summary><b>More details</b></summary>

### How it works

- Every upload is reviewed before it is public, and the uploader confirms they may share it.
- File contents are checked against the extension, so a renamed program is refused.
- Files are stored under random names outside the web folder. PDF files and pictures can open in the page, code is only shown as plain text, and all other files are sent as downloads.
- Forms are protected against cross-site requests, passwords are hashed and repeated sign-in attempts are limited.
- The link for a new password is signed. It works for one hour and only once.
- With a mail server, a student confirms the email before the first upload.
- A moderator publishes a file, or sends it back with a reason. The student can answer. Every decision stays in a log.
- Authors can ask to remove a file on the page `/remove`, without an account.
- At most 20 uploads a day for each person.

### Settings

Data is kept in the `instance` folder. Set `HUB_DATA` to move it. For a real server set `HUB_SECRET_KEY` and `HUB_HTTPS=1` and use a production WSGI server.

To check every file for viruses, set `HUB_SCAN` to the command of your scanner, for example `clamdscan --no-summary --fdpass`. The answer 0 means clean. Every other answer, also a broken scanner, stops the file.

To send links for the email and for a new password, set `HUB_URL` (the address of the site), `HUB_MAIL_FROM`, `HUB_SMTP` (`server:587`), `HUB_SMTP_USER` and `HUB_SMTP_PASSWORD`. Without a mail server, a moderator can make a link:

```
flask --app hub reset-link you@example.org
```

### Tests in detail

The tests cover the full path from upload to download, plus who can see, publish and delete a file.

### Limits in detail

One server and a SQLite database.

### Files

| Path | Contents |
|---|---|
| `code/hub.py` | routes, database, upload checks and commands |
| `code/templates/` | pages |
| `code/static/` | styles, and the Arabic words in `arabic.js` |
| `tests/` | tests |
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
- اقرأ لماذا أُعيد الملف، ثم رد
- اطلب حذف ملف، حتى بدون حساب
- استخدمه بالإنجليزية أو بالعربية

</div>

## License

MIT, see [LICENSE](LICENSE).

Made by [Abdallah Soliman](https://abdallahmsoliman.github.io/) · [LinkedIn](https://www.linkedin.com/in/abdallah392)
