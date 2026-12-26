import hmac
import os
import re
import secrets
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, flash, redirect, render_template, request, session, url_for
import mysql.connector
from werkzeug.security import check_password_hash, generate_password_hash

from ml_engine import calculate_match_percentage, categorize_problem, get_matched_skills

app = Flask(__name__)
app.secret_key = os.environ.get("IDEABRIDGE_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

db_config = {
    "host": os.environ.get("DB_HOST", "localhost"),
    "user": os.environ.get("DB_USER", "root"),
    "password": os.environ.get("DB_PASSWORD", ""),
    "database": os.environ.get("DB_NAME", "ideabridge_db"),
}

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._%+-]{1,62}[A-Za-z0-9])?@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$"
)
NAME_RE = re.compile(r"^[A-Za-z ]+$")
ALLOWED_MILESTONES = {"Pending", "In Progress", "Completed"}


def get_db_connection():
    return mysql.connector.connect(**db_config)


def ensure_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(24)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = ensure_csrf_token


def verify_csrf():
    token = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not token or not expected or not hmac.compare_digest(token, expected):
        flash("Security check failed (invalid CSRF token). Please retry.", "danger")
        return False
    return True


def login_required(role=None):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                flash("Please sign in to continue.", "warning")
                return redirect(url_for("index"))
            if role and session.get("role") != role:
                flash("You do not have permission to access that workspace.", "danger")
                target = "provider_dashboard" if session.get("role") == "provider" else "solver_dashboard"
                return redirect(url_for(target))
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def validate_name(name):
    cleaned = " ".join((name or "").strip().split())
    if len(cleaned) < 3 or len(cleaned) > 50:
        return False, "Name must be between 3 and 50 characters."
    if not NAME_RE.match(cleaned):
        return False, "Name can only contain letters and spaces."
    if not re.search(r"[A-Za-z]{2,}", cleaned):
        return False, "Please enter a valid full name."
    return True, cleaned


def validate_email(email):
    cleaned = (email or "").strip().lower()
    if not cleaned or " " in cleaned or len(cleaned) > 100 or cleaned.count("@") != 1:
        return False, "Enter a valid email address with no spaces (e.g., name@gmail.com)."
    if ".." in cleaned:
        return False, "Email address cannot contain consecutive dots (..)."

    local, _ = cleaned.split("@", 1)
    if len(local) < 3 or len(local) > 64:
        return False, "Email username (before @) must be 3 to 64 characters long."
    if not re.search(r"[a-z]", local):
        return False, "Email username must contain at least one letter."
    if not EMAIL_RE.match(cleaned):
        return False, "Enter a valid email format (e.g., name@gmail.com)."
    return True, cleaned


def validate_new_password(password):
    errors = []
    if not password or len(password) < 8 or len(password) > 20:
        errors.append("8 to 20 characters")
    if not re.search(r"[A-Z]", password or ""):
        errors.append("at least one uppercase letter")
    if not re.search(r"[a-z]", password or ""):
        errors.append("at least one lowercase letter")
    if not re.search(r"[0-9]", password or ""):
        errors.append("at least one number")
    if not re.search(r"[^A-Za-z0-9]", password or ""):
        errors.append("at least one special character")
    if errors:
        return False, "Password must include: " + ", ".join(errors) + "."
    return True, ""


def is_meaningful_text(text, min_len=25):
    cleaned = " ".join((text or "").strip().split())
    if len(cleaned) < min_len:
        return False
    letters = re.findall(r"[A-Za-z]", cleaned)
    words = re.findall(r"[A-Za-z]{2,}", cleaned)
    if len(letters) < 15 or len(words) < 3:
        return False
    if len(set(cleaned.lower())) <= 3:
        return False
    return True


def verify_password_and_upgrade(cursor, conn, user, plain_password):
    stored = user.get("password") or ""
    if stored.startswith(("scrypt:", "pbkdf2:", "argon2:")):
        return check_password_hash(stored, plain_password)
    if hmac.compare_digest(stored, plain_password):
        upgraded = generate_password_hash(plain_password)
        cursor.execute("UPDATE users SET password = %s WHERE id = %s", (upgraded, user["id"]))
        conn.commit()
        return True
    return False


@app.route("/")
def index():
    ensure_csrf_token()
    if "user_id" in session:
        return redirect(url_for("provider_dashboard" if session.get("role") == "provider" else "solver_dashboard"))
    return render_template("login.html")


@app.route("/login", methods=["POST"])
def login():
    if not verify_csrf():
        return redirect(url_for("index"))

    email_ok, email_or_err = validate_email(request.form.get("email", ""))
    password = request.form.get("password", "")
    if not email_ok:
        flash(email_or_err, "danger")
        return redirect(url_for("index"))
    if not password:
        flash("Password is required.", "danger")
        return redirect(url_for("index"))

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT * FROM users WHERE LOWER(email) = %s", (email_or_err,))
        user = cursor.fetchone()
        if user and verify_password_and_upgrade(cursor, conn, user, password):
            csrf = session.get("csrf_token")
            session.clear()
            session.permanent = True
            session["csrf_token"] = csrf or secrets.token_hex(24)
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]
            cursor.close()
            conn.close()
            return redirect(url_for("provider_dashboard" if user["role"] == "provider" else "solver_dashboard"))
        cursor.close()
        conn.close()
        flash("Invalid email or password.", "danger")
    except Exception:
        flash("Unable to sign in right now. Please try again.", "danger")
    return redirect(url_for("index"))


@app.route("/register", methods=["GET", "POST"])
def register():
    ensure_csrf_token()
    if request.method == "POST":
        if not verify_csrf():
            return render_template("register.html", form_data=request.form)

        name_ok, name_val = validate_name(request.form.get("name", ""))
        email_ok, email_val = validate_email(request.form.get("email", ""))
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        role = (request.form.get("role", "") or "").strip().lower()
        org_name = " ".join((request.form.get("org_name", "") or "").strip().split())[:150]
        skills = " ".join((request.form.get("skills", "") or "").strip().split())[:500]

        errors = []
        if not name_ok:
            errors.append(name_val)
        if not email_ok:
            errors.append(email_val)
        pw_ok, pw_err = validate_new_password(password)
        if not pw_ok:
            errors.append(pw_err)
        if password != confirm_password:
            errors.append("Password and Confirm Password must match.")
        if role not in ("provider", "solver"):
            errors.append("Please select a valid role.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template("register.html", form_data=request.form)

        try:
            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT id FROM users WHERE LOWER(email) = %s", (email_val,))
            if cursor.fetchone():
                cursor.close()
                conn.close()
                flash("This email address is already registered.", "danger")
                return render_template("register.html", form_data=request.form)

            pw_hash = generate_password_hash(password)
            c_write = conn.cursor()
            c_write.execute(
                """INSERT INTO users (name, email, password, role, org_name, skills)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                (name_val, email_val, pw_hash, role, org_name, skills),
            )
            conn.commit()
            c_write.close()
            cursor.close()
            conn.close()
            flash("Registration successful! Please sign in.", "success")
            return redirect(url_for("index"))
        except mysql.connector.IntegrityError:
            flash("This email address is already registered.", "danger")
        except Exception:
            flash("Registration could not be completed. Please try again.", "danger")

    return render_template("register.html", form_data={})


@app.route("/provider_dashboard", methods=["GET", "POST"])
@login_required(role="provider")
def provider_dashboard():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    if request.method == "POST":
        if not verify_csrf():
            cursor.close()
            conn.close()
            return redirect(url_for("provider_dashboard"))

        title = " ".join((request.form.get("title", "") or "").strip().split())
        description = (request.form.get("description", "") or "").strip()
        deadline_raw = (request.form.get("deadline", "") or "").strip()
        try:
            monetary_demand = max(0.0, float(request.form.get("monetary_demand") or 0.0))
        except ValueError:
            monetary_demand = 0.0

        deadline_val = None
        if deadline_raw:
            try:
                parsed_date = datetime.strptime(deadline_raw, "%Y-%m-%d").date()
                if parsed_date < datetime.now().date():
                    flash("Target deadline cannot be in the past.", "warning")
                    cursor.close()
                    conn.close()
                    return redirect(url_for("provider_dashboard"))
                deadline_val = parsed_date.isoformat()
            except ValueError:
                flash("Invalid deadline date format.", "warning")
                cursor.close()
                conn.close()
                return redirect(url_for("provider_dashboard"))

        if len(title) < 5 or len(title) > 200 or not re.search(r"[A-Za-z]{2,}", title):
            flash("Problem title must be 5–200 characters and contain meaningful text.", "danger")
        elif not is_meaningful_text(description, min_len=25):
            flash("Problem description must be at least 25 characters with meaningful technical details.", "danger")
        else:
            cursor.execute(
                """SELECT id FROM problems
                   WHERE provider_id = %s AND LOWER(title) = LOWER(%s) AND status != 'Cancelled'""",
                (session["user_id"], title),
            )
            if cursor.fetchone():
                flash("You already posted an active problem with this title.", "warning")
            else:
                domain = categorize_problem(f"{title} {description}")
                escrow_status = "Escrow Funded" if monetary_demand > 0 else "Unfunded"
                c_write = conn.cursor()
                c_write.execute(
                    """INSERT INTO problems
                       (provider_id, title, description, domain, monetary_demand, escrow_status, deadline, status)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, 'Open')""",
                    (session["user_id"], title, description, domain, monetary_demand, escrow_status, deadline_val),
                )
                conn.commit()
                c_write.close()
                flash(f"Problem posted and categorized under {domain}.", "success")

    cursor.execute(
        "SELECT * FROM problems WHERE provider_id = %s ORDER BY id DESC",
        (session["user_id"],),
    )
    problems = cursor.fetchall()

    for p in problems:
        cursor.execute(
            "SELECT COUNT(*) AS cnt FROM problem_collaborators WHERE problem_id = %s AND COALESCE(state, 'Active') = 'Active'",
            (p["id"],),
        )
        p["collab_count"] = cursor.fetchone()["cnt"]
        cursor.execute("SELECT COUNT(*) AS cnt FROM increments WHERE problem_id = %s", (p["id"],))
        p["updates_count"] = cursor.fetchone()["cnt"]

    cursor.execute(
        """
        SELECT
            u.id AS solver_id,
            u.name AS solver_name,
            p.id AS problem_id,
            p.title AS problem_title,
            p.status AS problem_status,
            p.provider_approved,
            (SELECT COUNT(*) FROM problem_collaborators pc WHERE pc.problem_id = p.id AND COALESCE(pc.state, 'Active') = 'Active') AS team_size,
            (SELECT COUNT(*) FROM increments i WHERE i.problem_id = p.id AND i.solver_id = u.id) AS updates_count,
            (SELECT ROUND(AVG(i.satisfaction_rating), 1)
             FROM increments i
             WHERE i.problem_id = p.id AND i.solver_id = u.id AND i.satisfaction_rating IS NOT NULL) AS avg_rating,
            (CASE WHEN p.submitted_by = u.id THEN 1 ELSE 0 END) AS submitted_final
        FROM problems p
        JOIN users u ON u.id IN (
            SELECT pc.solver_id FROM problem_collaborators pc WHERE pc.problem_id = p.id
            UNION
            SELECT i.solver_id FROM increments i WHERE i.problem_id = p.id
            UNION
            SELECT p.submitted_by WHERE p.submitted_by IS NOT NULL
        )
        WHERE p.provider_id = %s
        ORDER BY p.id DESC, updates_count DESC
        """,
        (session["user_id"],),
    )
    solver_work = cursor.fetchall()

    for row in solver_work:
        if row["provider_approved"] and row["submitted_final"]:
            row["work_pct"] = 100
        elif row["submitted_final"]:
            row["work_pct"] = 85
        else:
            row["work_pct"] = min(75, row["updates_count"] * 20)

    cursor.execute(
        """
        SELECT pr.id, pr.problem_id, pr.reason, pr.status, pr.created_at,
               p.title AS problem_title, u.name AS reporter_name
        FROM problem_reports pr
        JOIN problems p ON pr.problem_id = p.id
        JOIN users u ON pr.reporter_id = u.id
        WHERE p.provider_id = %s AND pr.status = 'Open'
        ORDER BY pr.created_at DESC
        """,
        (session["user_id"],),
    )
    reports = cursor.fetchall()

    cursor.close()
    conn.close()
    return render_template("provider_dashboard.html", problems=problems, solver_work=solver_work, reports=reports)


@app.route("/solver_dashboard")
@login_required(role="solver")
def solver_dashboard():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT skills FROM users WHERE id = %s", (session["user_id"],))
    solver = cursor.fetchone()
    solver_skills = solver["skills"] if solver else ""

    cursor.execute(
        """SELECT p.*, u.name AS provider_name
           FROM problems p
           JOIN users u ON p.provider_id = u.id
           WHERE COALESCE(p.moderation_status, 'Active') != 'Hidden'
             AND p.status != 'Cancelled'
           ORDER BY p.id DESC"""
    )
    problems = cursor.fetchall()

    for prob in problems:
        combined_text = f"{prob['title']} {prob['domain']} {prob['description']}"
        prob["match_percentage"] = calculate_match_percentage(solver_skills, combined_text)
        prob["matched_skills"] = get_matched_skills(solver_skills, combined_text)
        cursor.execute(
            "SELECT COUNT(*) AS count FROM problem_collaborators WHERE problem_id = %s AND COALESCE(state, 'Active') = 'Active'",
            (prob["id"],),
        )
        prob["active_workers"] = cursor.fetchone()["count"]

    problems.sort(key=lambda x: x["match_percentage"], reverse=True)
    cursor.close()
    conn.close()
    return render_template("solver_dashboard.html", problems=problems)


@app.route("/problem/<int:problem_id>")
@login_required()
def problem_detail(problem_id):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT p.*, u.name AS provider_name, s.name AS solver_submitter_name
           FROM problems p
           JOIN users u ON p.provider_id = u.id
           LEFT JOIN users s ON p.submitted_by = s.id
           WHERE p.id = %s""",
        (problem_id,),
    )
    problem = cursor.fetchone()
    if not problem:
        cursor.close()
        conn.close()
        flash("Problem not found.", "warning")
        return redirect(url_for("index"))

    if session.get("role") == "provider" and problem["provider_id"] != session["user_id"]:
        cursor.close()
        conn.close()
        flash("You can only manage problems you posted.", "danger")
        return redirect(url_for("provider_dashboard"))

    cursor.execute(
        """SELECT i.*, u.name AS solver_name
           FROM increments i
           JOIN users u ON i.solver_id = u.id
           WHERE i.problem_id = %s
           ORDER BY i.created_at ASC""",
        (problem_id,),
    )
    increments = cursor.fetchall()

    cursor.execute(
        """SELECT u.id, u.name, u.skills, pc.joined_at, COALESCE(pc.state, 'Active') AS state
           FROM problem_collaborators pc
           JOIN users u ON pc.solver_id = u.id
           WHERE pc.problem_id = %s
           ORDER BY pc.joined_at ASC""",
        (problem_id,),
    )
    collaborators = cursor.fetchall()

    active_collabs = [c for c in collaborators if c["state"] == "Active"]
    is_assigned_solver = any(c["id"] == session["user_id"] and c["state"] == "Active" for c in collaborators)

    total_updates = len(increments)
    for c in collaborators:
        solver_incs = [inc for inc in increments if inc["solver_id"] == c["id"]]
        c["updates_count"] = len(solver_incs)
        ratings = [inc["satisfaction_rating"] for inc in solver_incs if inc["satisfaction_rating"] is not None]
        c["avg_rating"] = round(sum(ratings) / len(ratings), 1) if ratings else None
        c["submitted_final"] = (problem["submitted_by"] == c["id"])
        if total_updates > 0:
            base_share = (c["updates_count"] / total_updates) * 80
            rating_bonus = ((c["avg_rating"] or 3.0) / 5.0) * 20 if c["updates_count"] > 0 else 0
            c["contribution_pct"] = min(100, round(base_share + rating_bonus))
        else:
            c["contribution_pct"] = 0

    total_raw_pct = sum(c["contribution_pct"] for c in collaborators)
    if total_raw_pct > 0:
        running = 0
        for idx, c in enumerate(collaborators):
            if idx < len(collaborators) - 1:
                norm = round((c["contribution_pct"] / total_raw_pct) * 100)
                c["contribution_pct"] = norm
                running += norm
            else:
                c["contribution_pct"] = max(0, 100 - running)

    demand = float(problem["monetary_demand"] or 0.0)
    fee_pct = float(problem["platform_fee_pct"] or 10.0)
    platform_fee = round(demand * (fee_pct / 100.0), 2)
    solver_payout = round(demand - platform_fee, 2)

    cursor.close()
    conn.close()
    return render_template(
        "problem_detail.html",
        problem=problem,
        increments=increments,
        collaborators=collaborators,
        active_collabs=active_collabs,
        is_assigned_solver=is_assigned_solver,
        platform_fee=platform_fee,
        solver_payout=solver_payout,
    )


@app.route("/join_problem/<int:problem_id>", methods=["POST"])
@login_required(role="solver")
def join_problem(problem_id):
    if not verify_csrf():
        return redirect(url_for("problem_detail", problem_id=problem_id))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT provider_approved, status FROM problems WHERE id = %s", (problem_id,))
    prob = cursor.fetchone()
    if not prob or prob["provider_approved"] or prob["status"] in ("Solved", "Patented", "Cancelled"):
        flash("This problem is closed for new solver assignments.", "info")
    else:
        c_write = conn.cursor()
        c_write.execute(
            """INSERT INTO problem_collaborators (problem_id, solver_id, state)
               VALUES (%s, %s, 'Active')
               ON DUPLICATE KEY UPDATE state = 'Active'""",
            (problem_id, session["user_id"]),
        )
        conn.commit()
        c_write.close()
        flash("You have joined this collaboration team.", "success")
    cursor.close()
    conn.close()
    return redirect(url_for("problem_detail", problem_id=problem_id))


@app.route("/submit_increment/<int:problem_id>", methods=["POST"])
@login_required(role="solver")
def submit_increment(problem_id):
    if not verify_csrf():
        return redirect(url_for("problem_detail", problem_id=problem_id))

    update_text = (request.form.get("update_text", "") or "").strip()
    milestone_status = request.form.get("milestone_status", "In Progress")
    if milestone_status not in ALLOWED_MILESTONES:
        milestone_status = "In Progress"
    if len(update_text) < 10:
        flash("Milestone update must be at least 10 characters.", "danger")
        return redirect(url_for("problem_detail", problem_id=problem_id))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT provider_approved, status FROM problems WHERE id = %s", (problem_id,))
    prob = cursor.fetchone()
    cursor.execute(
        "SELECT state FROM problem_collaborators WHERE problem_id = %s AND solver_id = %s",
        (problem_id, session["user_id"]),
    )
    collab = cursor.fetchone()

    if not prob or prob["provider_approved"] or prob["status"] == "Cancelled":
        flash("Project is locked or cancelled.", "warning")
    elif not collab or collab.get("state") != "Active":
        flash("Only assigned active collaborators can post progress updates.", "danger")
    else:
        c_write = conn.cursor()
        c_write.execute(
            """INSERT INTO increments (problem_id, solver_id, update_text, milestone_status)
               VALUES (%s, %s, %s, %s)""",
            (problem_id, session["user_id"], update_text, milestone_status),
        )
        if prob["status"] == "Open":
            c_write.execute("UPDATE problems SET status = 'In Progress' WHERE id = %s", (problem_id,))
        conn.commit()
        c_write.close()
        flash("Milestone update posted.", "success")
    cursor.close()
    conn.close()
    return redirect(url_for("problem_detail", problem_id=problem_id))


@app.route("/provide_feedback/<int:inc_id>/<int:problem_id>", methods=["POST"])
@login_required(role="provider")
def provide_feedback(inc_id, problem_id):
    if not verify_csrf():
        return redirect(url_for("problem_detail", problem_id=problem_id))

    feedback = (request.form.get("feedback_text", "") or "").strip()
    try:
        rating = int(request.form.get("satisfaction_rating", 0))
    except ValueError:
        rating = 0

    if len(feedback) < 3 or rating < 1 or rating > 5:
        flash("Provide feedback and a rating between 1 and 5.", "danger")
        return redirect(url_for("problem_detail", problem_id=problem_id))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT provider_id FROM problems WHERE id = %s", (problem_id,))
    prob = cursor.fetchone()
    if prob and prob["provider_id"] == session["user_id"]:
        c_write = conn.cursor()
        c_write.execute(
            """UPDATE increments SET feedback_text = %s, satisfaction_rating = %s
               WHERE id = %s AND problem_id = %s""",
            (feedback, rating, inc_id, problem_id),
        )
        conn.commit()
        c_write.close()
        flash("Feedback and rating recorded.", "success")
    else:
        flash("Unauthorized feedback attempt.", "danger")
    cursor.close()
    conn.close()
    return redirect(url_for("problem_detail", problem_id=problem_id))


@app.route("/fund_escrow/<int:problem_id>", methods=["POST"])
@login_required(role="provider")
def fund_escrow(problem_id):
    if not verify_csrf():
        return redirect(url_for("problem_detail", problem_id=problem_id))

    try:
        amount = max(0.0, float(request.form.get("monetary_demand") or 0.0))
    except ValueError:
        flash("Enter a valid non-negative reward amount.", "danger")
        return redirect(url_for("problem_detail", problem_id=problem_id))

    new_status = "Escrow Funded" if amount > 0 else "Unfunded"
    conn = get_db_connection()
    c_write = conn.cursor()
    c_write.execute(
        """UPDATE problems SET monetary_demand = %s, escrow_status = %s
           WHERE id = %s AND provider_id = %s AND provider_approved = FALSE""",
        (amount, new_status, problem_id, session["user_id"]),
    )
    conn.commit()
    c_write.close()
    conn.close()
    flash("Reward pool configuration updated (proposed escrow workflow).", "success")
    return redirect(url_for("problem_detail", problem_id=problem_id))


@app.route("/finalize_solution/<int:problem_id>", methods=["POST"])
@login_required(role="solver")
def finalize_solution(problem_id):
    if not verify_csrf():
        return redirect(url_for("problem_detail", problem_id=problem_id))

    solution_text = (request.form.get("solution_text", "") or "").strip()
    if not is_meaningful_text(solution_text, min_len=20):
        flash("Final solution must contain at least 20 meaningful characters.", "danger")
        return redirect(url_for("problem_detail", problem_id=problem_id))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT provider_approved, status, monetary_demand, escrow_status FROM problems WHERE id = %s", (problem_id,))
    prob = cursor.fetchone()
    cursor.execute(
        "SELECT state FROM problem_collaborators WHERE problem_id = %s AND solver_id = %s",
        (problem_id, session["user_id"]),
    )
    collab = cursor.fetchone()

    if not prob or prob["provider_approved"] or prob["status"] == "Cancelled":
        flash("This problem is already approved or cancelled.", "warning")
    elif not collab or collab.get("state") != "Active":
        flash("Join the collaboration team before submitting a final solution.", "danger")
    else:
        try:
            monetary_demand = max(0.0, float(request.form.get("monetary_demand") or 0.0))
        except ValueError:
            monetary_demand = float(prob["monetary_demand"] or 0.0)
        final_demand = monetary_demand if monetary_demand > 0 else float(prob["monetary_demand"] or 0.0)
        escrow_st = (
            prob["escrow_status"]
            if prob["escrow_status"] == "Escrow Funded"
            else ("Escrow Funded" if final_demand > 0 else "Unfunded")
        )
        c_write = conn.cursor()
        c_write.execute(
            """UPDATE problems
               SET solution_text = %s, submitted_by = %s, monetary_demand = %s,
                   escrow_status = %s, status = 'Pending Approval'
               WHERE id = %s""",
            (solution_text, session["user_id"], final_demand, escrow_st, problem_id),
        )
        conn.commit()
        c_write.close()
        flash("Final solution submitted for provider approval.", "info")
    cursor.close()
    conn.close()
    return redirect(url_for("problem_detail", problem_id=problem_id))


@app.route("/approve_solution/<int:problem_id>", methods=["POST"])
@login_required(role="provider")
def approve_solution(problem_id):
    if not verify_csrf():
        return redirect(url_for("problem_detail", problem_id=problem_id))

    approval_note = (request.form.get("approval_note", "") or "").strip()
    action_type = request.form.get("action_type", "solved")
    final_status = "Patented" if action_type == "patented" else "Solved"
    if len(approval_note) < 3:
        flash("Please include an approval note.", "danger")
        return redirect(url_for("problem_detail", problem_id=problem_id))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT monetary_demand FROM problems WHERE id = %s AND provider_id = %s",
        (problem_id, session["user_id"]),
    )
    prob = cursor.fetchone()
    if prob:
        escrow_after = "Released" if float(prob["monetary_demand"] or 0.0) > 0 else "Unfunded"
        c_write = conn.cursor()
        c_write.execute(
            """UPDATE problems
               SET provider_approved = TRUE, approval_note = %s, status = %s, escrow_status = %s
               WHERE id = %s AND provider_id = %s""",
            (approval_note, final_status, escrow_after, problem_id, session["user_id"]),
        )
        conn.commit()
        c_write.close()
        flash("Problem marked Provider Satisfied.", "success")
    cursor.close()
    conn.close()
    return redirect(url_for("problem_detail", problem_id=problem_id))


@app.route("/reassign_solver/<int:problem_id>/<int:solver_id>", methods=["POST"])
@login_required(role="provider")
def reassign_solver(problem_id, solver_id):
    if not verify_csrf():
        return redirect(url_for("problem_detail", problem_id=problem_id))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT provider_approved FROM problems WHERE id = %s AND provider_id = %s",
        (problem_id, session["user_id"]),
    )
    prob = cursor.fetchone()
    if prob and not prob["provider_approved"]:
        c_write = conn.cursor()
        c_write.execute(
            "UPDATE problem_collaborators SET state = 'Abandoned' WHERE problem_id = %s AND solver_id = %s",
            (problem_id, solver_id),
        )
        c_write.execute(
            """UPDATE problems
               SET status = CASE WHEN submitted_by = %s THEN 'In Progress' ELSE status END,
                   submitted_by = CASE WHEN submitted_by = %s THEN NULL ELSE submitted_by END
               WHERE id = %s""",
            (solver_id, solver_id, problem_id),
        )
        conn.commit()
        c_write.close()
        flash("Solver unassigned; problem reopened for reassignment.", "info")
    cursor.close()
    conn.close()
    return redirect(url_for("problem_detail", problem_id=problem_id))


@app.route("/cancel_problem/<int:problem_id>", methods=["POST"])
@login_required(role="provider")
def cancel_problem(problem_id):
    if not verify_csrf():
        return redirect(url_for("problem_detail", problem_id=problem_id))

    reason = (request.form.get("cancel_reason", "") or "").strip()
    if len(reason) < 5:
        flash("Provide a brief reason for cancelling this problem.", "danger")
        return redirect(url_for("problem_detail", problem_id=problem_id))

    conn = get_db_connection()
    c_write = conn.cursor()
    c_write.execute(
        """UPDATE problems
           SET status = 'Cancelled', cancel_reason = %s, cancelled_at = NOW(),
               escrow_status = CASE WHEN escrow_status = 'Escrow Funded' THEN 'Unfunded' ELSE escrow_status END
           WHERE id = %s AND provider_id = %s AND provider_approved = FALSE""",
        (reason, problem_id, session["user_id"]),
    )
    conn.commit()
    c_write.close()
    conn.close()
    flash("Problem cancelled safely.", "warning")
    return redirect(url_for("provider_dashboard"))


@app.route("/report_problem/<int:problem_id>", methods=["POST"])
@login_required()
def report_problem(problem_id):
    if not verify_csrf():
        return redirect(url_for("problem_detail", problem_id=problem_id))

    reason = (request.form.get("report_reason", "") or "").strip()
    if len(reason) < 5:
        flash("Please specify why you are reporting this problem.", "danger")
        return redirect(url_for("problem_detail", problem_id=problem_id))

    conn = get_db_connection()
    c_write = conn.cursor()
    c_write.execute(
        "INSERT INTO problem_reports (problem_id, reporter_id, reason) VALUES (%s, %s, %s)",
        (problem_id, session["user_id"], reason),
    )
    c_write.execute(
        "UPDATE problems SET is_reported = 1, report_reason = %s WHERE id = %s",
        (reason, problem_id),
    )
    conn.commit()
    c_write.close()
    conn.close()
    flash("Submission reported for review.", "info")
    return redirect(url_for("problem_detail", problem_id=problem_id))


@app.route("/moderate_report/<int:report_id>", methods=["POST"])
@login_required(role="provider")
def moderate_report(report_id):
    if not verify_csrf():
        return redirect(url_for("provider_dashboard"))

    decision = request.form.get("decision", "dismiss")
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT pr.problem_id FROM problem_reports pr
           JOIN problems p ON pr.problem_id = p.id
           WHERE pr.id = %s AND p.provider_id = %s""",
        (report_id, session["user_id"]),
    )
    row = cursor.fetchone()
    if row:
        c_write = conn.cursor()
        if decision == "hide":
            c_write.execute("UPDATE problems SET moderation_status = 'Hidden' WHERE id = %s", (row["problem_id"],))
            c_write.execute("UPDATE problem_reports SET status = 'Reviewed' WHERE id = %s", (report_id,))
            flash("Reported problem hidden from solver feed.", "warning")
        else:
            c_write.execute("UPDATE problem_reports SET status = 'Dismissed' WHERE id = %s", (report_id,))
            flash("Report dismissed.", "info")
        conn.commit()
        c_write.close()
    cursor.close()
    conn.close()
    return redirect(url_for("provider_dashboard"))


@app.route("/raise_dispute/<int:problem_id>", methods=["POST"])
@login_required()
def raise_dispute(problem_id):
    if not verify_csrf():
        return redirect(url_for("problem_detail", problem_id=problem_id))

    reason = (request.form.get("dispute_reason", "") or "").strip()
    if len(reason) < 5:
        flash("Please provide a clear dispute reason.", "danger")
        return redirect(url_for("problem_detail", problem_id=problem_id))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT provider_id, provider_approved FROM problems WHERE id = %s", (problem_id,))
    prob = cursor.fetchone()
    cursor.execute(
        "SELECT 1 FROM problem_collaborators WHERE problem_id = %s AND solver_id = %s",
        (problem_id, session["user_id"]),
    )
    is_collab = cursor.fetchone() is not None

    if not prob or prob["provider_approved"]:
        flash("Dispute cannot be opened for this problem.", "warning")
    elif prob["provider_id"] != session["user_id"] and not is_collab:
        flash("Only the problem provider or an assigned solver can raise a dispute.", "danger")
    else:
        c_write = conn.cursor()
        c_write.execute(
            """UPDATE problems
               SET status = 'Disputed',
                   escrow_status = CASE WHEN monetary_demand > 0 THEN 'Disputed' ELSE escrow_status END,
                   approval_note = %s
               WHERE id = %s""",
            (f"DISPUTE: {reason}", problem_id),
        )
        conn.commit()
        c_write.close()
        flash("Dispute logged for review.", "warning")
    cursor.close()
    conn.close()
    return redirect(url_for("problem_detail", problem_id=problem_id))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "0") == "1")