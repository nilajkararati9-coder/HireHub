import io
import os
import secrets
import sqlite3
import threading
from datetime import date, time, timedelta
from functools import wraps
from pathlib import Path
from xml.sax.saxutils import escape

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, send_file, session, url_for)
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).resolve().parent
DB_PATH = BASE / "db.sqlite"
PDF_PATH = BASE / "interview_details.pdf"
pdf_lock = threading.Lock()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

JOB_TYPES = ["Full-time", "Part-time", "Internship", "Contract", "Remote"]
APP_STATUSES = ["Applied", "Shortlisted", "Selected", "Rejected"]


# ---------- Database ----------
def connect():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def db():
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def close_db(_error):
    con = g.pop("db", None)
    if con:
        con.close()


def query(sql, args=(), one=False):
    rows = db().execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()):
    cur = db().execute(sql, args)
    db().commit()
    return cur


def init_db():
    con = connect()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('employer','seeker')),
        headline TEXT DEFAULT '', phone TEXT DEFAULT '',
        location TEXT DEFAULT '', skills TEXT DEFAULT '',
        experience TEXT DEFAULT '', education TEXT DEFAULT '',
        bio TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS jobs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        employer_id INTEGER NOT NULL REFERENCES users(id),
        title TEXT NOT NULL, company TEXT NOT NULL,
        location TEXT NOT NULL, type TEXT NOT NULL,
        salary TEXT DEFAULT '', skills TEXT DEFAULT '',
        description TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Open',
        created TEXT NOT NULL DEFAULT CURRENT_DATE
    );
    CREATE TABLE IF NOT EXISTS applications(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        job_id INTEGER NOT NULL REFERENCES jobs(id),
        seeker_id INTEGER NOT NULL REFERENCES users(id),
        cover TEXT DEFAULT '',
        status TEXT NOT NULL DEFAULT 'Applied',
        interview_date TEXT, interview_time TEXT,
        venue TEXT, interviewer TEXT, notes TEXT,
        applied TEXT NOT NULL DEFAULT CURRENT_DATE,
        UNIQUE(job_id, seeker_id)
    );
    """)
    if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        seed(con)
    con.commit()
    con.close()


def seed(con):
    pw = generate_password_hash("password123")
    users = [
        ("Anita Rao", "hr@technova.com", "employer", "HR Manager", "Bengaluru", ""),
        ("Vikram Shah", "careers@greenleaf.com", "employer", "Talent Lead", "Pune", ""),
        ("Rahul Patil", "rahul@example.com", "seeker", "Python Developer",
         "Belagavi", "Python, Flask, SQL"),
        ("Sneha Kulkarni", "sneha@example.com", "seeker", "UI Designer",
         "Hubballi", "HTML, CSS, Figma"),
    ]
    for name, email, role, headline, loc, skills in users:
        con.execute("""INSERT INTO users(name,email,password,role,headline,location,skills)
                       VALUES(?,?,?,?,?,?,?)""",
                    (name, email, pw, role, headline, loc, skills))
    jobs = [
        (1, "Python Developer", "TechNova", "Bengaluru", "Full-time", "₹6-9 LPA",
         "Python, Flask, SQL", "Build and maintain web applications and REST APIs."),
        (1, "Frontend Intern", "TechNova", "Remote", "Internship", "₹15,000/month",
         "HTML, CSS, JavaScript", "Create responsive user interfaces with our design team."),
        (2, "Data Analyst", "GreenLeaf Analytics", "Pune", "Full-time", "₹5-7 LPA",
         "SQL, Excel, Power BI", "Turn business data into clear reports and dashboards."),
        (2, "UI/UX Designer", "GreenLeaf Analytics", "Hubballi", "Contract", "₹4-6 LPA",
         "Figma, Prototyping", "Design user flows and prototypes for client products."),
    ]
    con.executemany("""INSERT INTO jobs(employer_id,title,company,location,type,
                       salary,skills,description) VALUES(?,?,?,?,?,?,?,?)""", jobs)
    interview = (date.today() + timedelta(days=7)).isoformat()
    con.execute("""INSERT INTO applications(job_id,seeker_id,cover,status,
                   interview_date,interview_time,venue,interviewer,notes)
                   VALUES(1,3,'I enjoy building Flask apps.','Selected',?,'10:30',
                   'TechNova Office, Bengaluru','Anita Rao',
                   'Bring your resume and a photo ID.')""", (interview,))
    con.execute("""INSERT INTO applications(job_id,seeker_id,cover,status)
                   VALUES(4,4,'My portfolio is ready to share.','Shortlisted')""")
    con.execute("""INSERT INTO applications(job_id,seeker_id,cover)
                   VALUES(2,4,'I would love to learn with your team.')""")


# ---------- Security ----------
@app.before_request
def load_user_and_check_csrf():
    uid = session.get("uid")
    g.user = query("SELECT * FROM users WHERE id=?", (uid,), one=True) if uid else None
    if request.method == "POST":
        token = session.get("csrf")
        if not token or request.form.get("csrf") != token:
            abort(400, "Your form expired. Go back, refresh and try again.")


@app.context_processor
def inject_globals():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return dict(csrf_token=session["csrf"], job_types=JOB_TYPES,
                app_statuses=APP_STATUSES, today=date.today().isoformat())


def login_required(role=None):
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(*args, **kwargs):
            if not g.user:
                flash("Please log in to continue.", "warning")
                return redirect(url_for("login"))
            if role and g.user["role"] != role:
                abort(403)
            return view_func(*args, **kwargs)
        return wrapper
    return decorator


def owned_job(job_id):
    job = query("SELECT * FROM jobs WHERE id=? AND employer_id=?",
                (job_id, g.user["id"]), one=True)
    if not job:
        abort(404)
    return job


def field(name):
    return request.form.get(name, "").strip()


# ---------- Authentication ----------
@app.route("/")
def index():
    stats = query("""SELECT
        (SELECT COUNT(*) FROM jobs WHERE status='Open') AS jobs,
        (SELECT COUNT(*) FROM users WHERE role='employer') AS employers,
        (SELECT COUNT(*) FROM users WHERE role='seeker') AS seekers""", one=True)
    return render_template("index.html", stats=stats)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name, email = field("name"), field("email").lower()
        password, role = request.form.get("password", ""), field("role")
        if not name or "@" not in email or role not in ("employer", "seeker"):
            flash("Fill in all fields correctly.", "danger")
        elif len(password) < 6:
            flash("Password must be at least 6 characters.", "danger")
        else:
            try:
                execute("INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)",
                        (name, email, generate_password_hash(password), role))
                flash("Account created. Please log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That email is already registered.", "danger")
    return render_template("register.html", form=request.form)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = query("SELECT * FROM users WHERE email=?",
                     (field("email").lower(),), one=True)
        if user and check_password_hash(user["password"],
                                        request.form.get("password", "")):
            session.clear()
            session["uid"] = user["id"]
            flash(f"Welcome, {user['name']}!", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


# ---------- Jobs ----------
@app.route("/home")
@login_required()
def home():
    q = request.args.get("q", "").strip()
    location = request.args.get("location", "").strip()
    jtype = request.args.get("type", "")
    sql = """SELECT j.*,
             (SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) AS total,
             (SELECT status FROM applications a
              WHERE a.job_id=j.id AND a.seeker_id=?) AS my_status
             FROM jobs j WHERE 1=1"""
    args = [g.user["id"]]
    if g.user["role"] == "employer":
        sql += " AND j.employer_id=?"
        args.append(g.user["id"])
    else:
        sql += " AND j.status='Open'"
    if q:
        sql += " AND (j.title LIKE ? OR j.company LIKE ? OR j.skills LIKE ?)"
        args += [f"%{q}%"] * 3
    if location:
        sql += " AND j.location LIKE ?"
        args.append(f"%{location}%")
    if jtype in JOB_TYPES:
        sql += " AND j.type=?"
        args.append(jtype)
    jobs = query(sql + " ORDER BY j.id DESC", args)
    return render_template("home.html", jobs=jobs, q=q,
                           location=location, jtype=jtype)


@app.route("/add", methods=["GET", "POST"])
@app.route("/add/<int:job_id>", methods=["GET", "POST"])
@login_required("employer")
def add(job_id=None):
    job = owned_job(job_id) if job_id else None
    if request.method == "POST":
        keys = ["title", "company", "location", "type", "salary",
                "skills", "description", "status"]
        data = {k: field(k) for k in keys}
        required = ["title", "company", "location", "description"]
        if (not all(data[k] for k in required) or data["type"] not in JOB_TYPES
                or data["status"] not in ("Open", "Closed")):
            flash("Please complete all required fields.", "danger")
            return render_template("add.html", job=data, job_id=job_id)
        values = [data[k] for k in keys]
        if job_id:
            execute("""UPDATE jobs SET title=?,company=?,location=?,type=?,salary=?,
                       skills=?,description=?,status=? WHERE id=?""", values + [job_id])
            flash("Job updated.", "success")
        else:
            job_id = execute("""INSERT INTO jobs(title,company,location,type,salary,
                                skills,description,status,employer_id)
                                VALUES(?,?,?,?,?,?,?,?,?)""",
                             values + [g.user["id"]]).lastrowid
            flash("Job published.", "success")
        return redirect(url_for("view", job_id=job_id))
    return render_template("add.html", job=job, job_id=job_id)


@app.route("/job/<int:job_id>")
@login_required()
def view(job_id):
    job = query("SELECT * FROM jobs WHERE id=?", (job_id,), one=True)
    if not job:
        abort(404)
    mine, applicants = None, []
    if g.user["role"] == "seeker":
        mine = query("SELECT * FROM applications WHERE job_id=? AND seeker_id=?",
                     (job_id, g.user["id"]), one=True)
    elif job["employer_id"] == g.user["id"]:
        applicants = query("""SELECT a.*, u.name, u.email, u.skills
                              FROM applications a JOIN users u ON u.id=a.seeker_id
                              WHERE a.job_id=? ORDER BY a.id DESC""", (job_id,))
    return render_template("view.html", job=job, mine=mine, applicants=applicants)


@app.route("/job/<int:job_id>/toggle", methods=["POST"])
@login_required("employer")
def toggle(job_id):
    job = owned_job(job_id)
    new = "Closed" if job["status"] == "Open" else "Open"
    execute("UPDATE jobs SET status=? WHERE id=?", (new, job_id))
    flash(f"Job status changed to {new}.", "info")
    return redirect(url_for("view", job_id=job_id))


@app.route("/job/<int:job_id>/apply", methods=["POST"])
@login_required("seeker")
def apply(job_id):
    job = query("SELECT * FROM jobs WHERE id=?", (job_id,), one=True)
    if not job or job["status"] != "Open":
        flash("This job is no longer accepting applications.", "warning")
        return redirect(url_for("home"))
    try:
        execute("INSERT INTO applications(job_id,seeker_id,cover) VALUES(?,?,?)",
                (job_id, g.user["id"], field("cover")))
        flash("Application submitted.", "success")
    except sqlite3.IntegrityError:
        flash("You have already applied.", "info")
    return redirect(url_for("view", job_id=job_id))


@app.route("/application/<int:app_id>/update", methods=["POST"])
@login_required("employer")
def update_application(app_id):
    row = query("""SELECT a.job_id FROM applications a JOIN jobs j ON j.id=a.job_id
                   WHERE a.id=? AND j.employer_id=?""",
                (app_id, g.user["id"]), one=True)
    if not row:
        abort(404)
    status = field("status")
    if status not in APP_STATUSES:
        abort(400)
    d, t, venue, person, notes = (field(k) for k in (
        "interview_date", "interview_time", "venue", "interviewer", "notes"))
    if status == "Selected":
        try:
            valid = date.fromisoformat(d) >= date.today() and time.fromisoformat(t)
        except ValueError:
            valid = False
        if not valid or not venue:
            flash("Enter a future date, a time and a venue.", "danger")
            return redirect(url_for("view", job_id=row["job_id"]))
    else:
        d = t = venue = person = notes = None
    execute("""UPDATE applications SET status=?,interview_date=?,interview_time=?,
               venue=?,interviewer=?,notes=? WHERE id=?""",
            (status, d, t, venue, person, notes, app_id))
    flash("Application updated.", "success")
    return redirect(url_for("view", job_id=row["job_id"]))


# ---------- PDF letter ----------
def build_letter(a):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title="Interview Details")
    s = getSampleStyleSheet()

    def p(text, style="BodyText"):
        return Paragraph(escape(str(text)), s[style])

    rows = [["Position", a["title"]], ["Company", a["company"]],
            ["Date", date.fromisoformat(a["interview_date"]).strftime("%d %B %Y")],
            ["Time", a["interview_time"]], ["Venue", a["venue"]],
            ["Interviewer", a["interviewer"] or "Hiring Team"]]
    table = Table([[p(k), p(v)] for k, v in rows], colWidths=[110, 340])
    table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef2ff")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))
    doc.build([
        p(a["company"], "Title"), p("Interview Call Letter", "Heading2"),
        p(f"Date of issue: {date.today():%d %B %Y}"), Spacer(1, 16),
        p(f"Dear {a['name']},"),
        p("Congratulations! You have been selected to attend an interview. "
          "The details are given below."),
        Spacer(1, 12), table, Spacer(1, 16),
        p(f"Instructions: {a['notes'] or 'Please arrive 15 minutes early.'}"),
        Spacer(1, 24), p("Regards,"), p(f"HR Team, {a['company']}"),
    ])
    return buf.getvalue()


@app.route("/application/<int:app_id>/letter")
@login_required()
def letter(app_id):
    a = query("""SELECT a.*, j.title, j.company, j.employer_id, u.name
                 FROM applications a JOIN jobs j ON j.id=a.job_id
                 JOIN users u ON u.id=a.seeker_id WHERE a.id=?""",
              (app_id,), one=True)
    if not a or g.user["id"] not in (a["seeker_id"], a["employer_id"]):
        abort(404)
    if a["status"] != "Selected":
        abort(403)
    data = build_letter(a)
    with pdf_lock:
        PDF_PATH.write_bytes(data)  # saved in the project folder
    return send_file(io.BytesIO(data), mimetype="application/pdf",
                     as_attachment=True, download_name="interview_details.pdf")


# ---------- Profile and dashboard ----------
@app.route("/profile", methods=["GET", "POST"])
@app.route("/profile/<int:user_id>")
@login_required()
def profile(user_id=None):
    if request.method == "POST":
        keys = ["name", "headline", "phone", "location", "skills",
                "experience", "education", "bio"]
        values = [field(k) for k in keys]
        if not values[0]:
            flash("Name is required.", "danger")
        else:
            execute("""UPDATE users SET name=?,headline=?,phone=?,location=?,skills=?,
                       experience=?,education=?,bio=? WHERE id=?""",
                    values + [g.user["id"]])
            flash("Profile saved.", "success")
        return redirect(url_for("profile"))
    person, editable = g.user, True
    if user_id and user_id != g.user["id"]:
        # Employers may only see candidates who applied to their jobs
        person = query("""SELECT DISTINCT u.* FROM users u
                          JOIN applications a ON a.seeker_id=u.id
                          JOIN jobs j ON j.id=a.job_id
                          WHERE u.id=? AND j.employer_id=?""",
                       (user_id, g.user["id"]), one=True)
        editable = False
        if not person:
            abort(404)
    return render_template("profile.html", person=person, editable=editable)


@app.route("/dashboard")
@login_required()
def dashboard():
    uid = g.user["id"]
    employer = g.user["role"] == "employer"
    where = "j.employer_id=?" if employer else "a.seeker_id=?"
    apps = query(f"""SELECT a.*, j.title, j.company, u.name FROM applications a
                     JOIN jobs j ON j.id=a.job_id JOIN users u ON u.id=a.seeker_id
                     WHERE {where} ORDER BY a.id DESC""", (uid,))
    by_status = [sum(a["status"] == s for a in apps) for s in APP_STATUSES]
    if employer:
        rows = query("""SELECT j.title AS label, COUNT(a.id) AS n FROM jobs j
                        LEFT JOIN applications a ON a.job_id=j.id
                        WHERE j.employer_id=? GROUP BY j.id""", (uid,))
        open_jobs = query("""SELECT COUNT(*) AS n FROM jobs
                             WHERE employer_id=? AND status='Open'""",
                          (uid,), one=True)["n"]
        cards = [("My Jobs", len(rows)), ("Open Jobs", open_jobs)]
    else:
        rows = query("""SELECT type AS label, COUNT(*) AS n FROM jobs
                        WHERE status='Open' GROUP BY type""")
        cards = [("Open Jobs", sum(r["n"] for r in rows)),
                 ("Shortlisted", by_status[1])]
    cards += [("Applications", len(apps)), ("Selected", by_status[2])]
    return render_template("dashboard.html", apps=apps, cards=cards,
                           by_status=by_status,
                           labels=[r["label"] for r in rows],
                           counts=[r["n"] for r in rows])


init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")