
import os
import time
import sqlite3
import secrets
import smtplib
import hashlib

from email.message import EmailMessage
from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash


app = Flask(__name__)

app.secret_key = os.getenv(
    "SSAMS_SECRET_KEY",
    "change-this-secret-key-before-deployment"
)

DATABASE = "smart_student.db"

SENDER_EMAIL = os.getenv("SSAMS_EMAIL")
APP_PASSWORD = os.getenv("SSAMS_APP_PASSWORD")

OTP_EXPIRY = 300
OTP_COOLDOWN = 60
MAX_ATTEMPTS = 3
INVITATION_EXPIRY = 86400

MAIN_ADMIN_EMAIL = "kummaraguntasarika@gmail.com"
OLD_ADMIN_EMAIL = "admin@ssams.com"


# Connect to database
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# Create tables
def create_admin_table():

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

    # Add password column to students if needed
    cursor.execute("PRAGMA table_info(students)")
    columns = [column[1] for column in cursor.fetchall()]

    if "password" not in columns:
        cursor.execute(
            "ALTER TABLE students ADD COLUMN password TEXT"
        )

    # OTP table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS admin_otps (
            admin_id INTEGER PRIMARY KEY,
            otp_hash TEXT NOT NULL,
            expires_at REAL NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_sent REAL NOT NULL,
            FOREIGN KEY(admin_id) REFERENCES admins(id)
            ON DELETE CASCADE
        )
    """)

    # Admin invitations table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS admin_invitations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            token_hash TEXT NOT NULL,
            expires_at REAL NOT NULL
        )
    """)

    # Update old admin email
    cursor.execute(
        "SELECT id FROM admins WHERE email = ?",
        (OLD_ADMIN_EMAIL,)
    )
    old_admin = cursor.fetchone()

    cursor.execute(
        "SELECT id FROM admins WHERE email = ?",
        (MAIN_ADMIN_EMAIL,)
    )
    new_admin = cursor.fetchone()

    if old_admin and not new_admin:
        cursor.execute(
            "UPDATE admins SET email = ? WHERE id = ?",
            (MAIN_ADMIN_EMAIL, old_admin[0])
        )

    # Create first admin only if no admin exists
    cursor.execute("SELECT COUNT(*) FROM admins")
    admin_count = cursor.fetchone()[0]

    if admin_count == 0:

        initial_password = os.getenv("SSAMS_INITIAL_ADMIN_PASSWORD")

        if not initial_password:
            conn.close()
            raise RuntimeError(
                "Set SSAMS_INITIAL_ADMIN_PASSWORD before creating the first admin."
            )

        password_hash = generate_password_hash(initial_password)

        cursor.execute("""
            INSERT INTO admins (email, password)
            VALUES (?, ?)
        """, (MAIN_ADMIN_EMAIL, password_hash))

    conn.commit()
    conn.close()


# Send email using Gmail
def send_email(receiver_email, subject, content):

    if not SENDER_EMAIL or not APP_PASSWORD:
        raise ValueError("Email credentials are not configured.")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = SENDER_EMAIL
    message["To"] = receiver_email
    message.set_content(content)

    with smtplib.SMTP("smtp.gmail.com", 587) as server:
        server.starttls()
        server.login(SENDER_EMAIL, APP_PASSWORD)
        server.send_message(message)


# Generate and send OTP
def send_otp_email(receiver_email):

    otp = str(secrets.randbelow(900000) + 100000)

    send_email(
        receiver_email,
        "SSAMS Admin Login OTP",
        f"""
Hello Admin,

Your Smart Student Academic Management System login OTP is:

{otp}

This OTP expires in 5 minutes.
Do not share this OTP with anyone.

Regards,
SSAMS Team
"""
    )

    return otp


# Create OTP challenge
def create_otp_challenge(admin_id, email):

    otp = send_otp_email(email)

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT OR REPLACE INTO admin_otps
        (admin_id, otp_hash, expires_at, attempts, last_sent)
        VALUES (?, ?, ?, 0, ?)
    """, (
        admin_id,
        generate_password_hash(otp),
        time.time() + OTP_EXPIRY,
        time.time()
    ))

    conn.commit()
    conn.close()


# Send admin invitation email
def send_invitation_email(receiver_email, invitation_link):

    send_email(
        receiver_email,
        "SSAMS New Admin Invitation",
        f"""
Hello,

You have been invited to become an administrator
of the Smart Student Academic Management System.

Click the link below to create your admin account:

{invitation_link}

This invitation link expires in 24 hours.

Regards,
SSAMS Team
"""
    )


# Student login
@app.route("/", methods=["GET", "POST"])
def student_login():

    if "student_id" in session:
        return redirect(url_for("student_dashboard"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, name, department, year, email, password
            FROM students
            WHERE LOWER(email) = ?
        """, (email,))

        student = cursor.fetchone()
        conn.close()

        if student and student[5] and check_password_hash(
            student[5], password
        ):

            session.clear()
            session["student_id"] = student[0]

            return redirect(url_for("student_dashboard"))

        return render_template(
            "login.html",
            error="Invalid email or password!"
        )

    return render_template("login.html")


# Admin login
@app.route("/admin", methods=["GET", "POST"])
def admin():

    if "admin" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT id, email, password FROM admins WHERE email = ?",
            (email,)
        )

        admin_data = cursor.fetchone()
        conn.close()

        if admin_data and check_password_hash(
            admin_data[2], password
        ):

            try:
                create_otp_challenge(admin_data[0], admin_data[1])

                session.clear()
                session["pending_admin_id"] = admin_data[0]
                session["pending_admin_email"] = admin_data[1]

                return redirect(url_for("verify_otp"))

            except Exception:
                return render_template(
                    "admin.html",
                    error="OTP email could not be sent. Check email configuration."
                )

        return render_template(
            "admin.html",
            error="Invalid email or password!"
        )

    return render_template("admin.html")


# OTP verification
@app.route("/admin/verify-otp", methods=["GET", "POST"])
def verify_otp():

    admin_id = session.get("pending_admin_id")

    if not admin_id:
        return redirect(url_for("admin"))

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT otp_hash, expires_at, attempts
        FROM admin_otps
        WHERE admin_id = ?
    """, (admin_id,))

    otp_data = cursor.fetchone()

    if not otp_data:
        conn.close()
        session.clear()
        return redirect(url_for("admin"))

    if time.time() > otp_data[1]:

        cursor.execute(
            "DELETE FROM admin_otps WHERE admin_id = ?",
            (admin_id,)
        )

        conn.commit()
        conn.close()

        session.clear()

        return render_template(
            "verify_otp.html",
            error="OTP expired. Please log in again."
        )

    if request.method == "POST":

        entered_otp = request.form.get("otp", "").strip()

        if (
            entered_otp.isdigit()
            and len(entered_otp) == 6
            and check_password_hash(otp_data[0], entered_otp)
        ):

            cursor.execute(
                "DELETE FROM admin_otps WHERE admin_id = ?",
                (admin_id,)
            )

            conn.commit()
            conn.close()

            email = session.get("pending_admin_email")

            session.clear()
            session["admin"] = email

            return redirect(url_for("dashboard"))

        attempts = otp_data[2] + 1

        if attempts >= MAX_ATTEMPTS:

            cursor.execute(
                "DELETE FROM admin_otps WHERE admin_id = ?",
                (admin_id,)
            )

            conn.commit()
            conn.close()

            session.clear()

            return render_template(
                "verify_otp.html",
                error="Too many incorrect attempts. Please log in again."
            )

        cursor.execute("""
            UPDATE admin_otps
            SET attempts = ?
            WHERE admin_id = ?
        """, (attempts, admin_id))

        conn.commit()
        conn.close()

        return render_template(
            "verify_otp.html",
            error=f"Incorrect OTP. {MAX_ATTEMPTS - attempts} attempts remaining."
        )

    conn.close()
    return render_template("verify_otp.html")


# Resend OTP
@app.route("/admin/resend-otp")
def resend_otp():

    admin_id = session.get("pending_admin_id")
    email = session.get("pending_admin_email")

    if not admin_id or not email:
        return redirect(url_for("admin"))

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT last_sent
        FROM admin_otps
        WHERE admin_id = ?
    """, (admin_id,))

    otp_data = cursor.fetchone()

    if not otp_data:
        conn.close()
        session.clear()
        return redirect(url_for("admin"))

    remaining = OTP_COOLDOWN - (time.time() - otp_data[0])

    if remaining > 0:
        conn.close()

        return render_template(
            "verify_otp.html",
            error=f"Please wait {int(remaining) + 1} seconds before requesting another OTP."
        )

    conn.close()

    try:
        create_otp_challenge(admin_id, email)

        return render_template(
            "verify_otp.html",
            message="A new OTP has been sent to your email."
        )

    except Exception:
        return render_template(
            "verify_otp.html",
            error="Unable to send OTP. Please try again later."
        )


# Invite new admin
@app.route("/admin/invite", methods=["GET", "POST"])
def invite_admin():

    if "admin" not in session:
        return redirect(url_for("admin"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()

        if not email:
            return render_template(
                "invite_admin.html",
                error="Please enter an email address."
            )

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT id FROM admins WHERE email = ?",
            (email,)
        )

        existing_admin = cursor.fetchone()

        if existing_admin:
            conn.close()

            return render_template(
                "invite_admin.html",
                error="This email is already registered as an admin."
            )

        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()

        expires_at = time.time() + INVITATION_EXPIRY

        cursor.execute("""
            INSERT OR REPLACE INTO admin_invitations
            (email, token_hash, expires_at)
            VALUES (?, ?, ?)
        """, (email, token_hash, expires_at))

        conn.commit()
        conn.close()

        invitation_link = url_for(
            "accept_admin_invitation",
            token=token,
            _external=True
        )

        try:
            send_invitation_email(email, invitation_link)

            return render_template(
                "invite_admin.html",
                message="Invitation sent successfully!"
            )

        except Exception:
            conn = get_db()
            cursor = conn.cursor()

            cursor.execute(
                "DELETE FROM admin_invitations WHERE email = ?",
                (email,)
            )

            conn.commit()
            conn.close()

            return render_template(
                "invite_admin.html",
                error="Unable to send invitation email. Please try again."
            )

    return render_template("invite_admin.html")


# Accept admin invitation
@app.route("/admin/accept-invitation/<token>", methods=["GET", "POST"])
def accept_admin_invitation(token):

    token_hash = hashlib.sha256(token.encode()).hexdigest()

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT email, expires_at
        FROM admin_invitations
        WHERE token_hash = ?
    """, (token_hash,))

    invitation = cursor.fetchone()

    if not invitation:
        conn.close()

        return render_template(
            "accept_admin.html",
            error="Invalid invitation link.",
            token=None
        )

    email = invitation[0]
    expires_at = invitation[1]

    if time.time() > expires_at:

        cursor.execute(
            "DELETE FROM admin_invitations WHERE token_hash = ?",
            (token_hash,)
        )

        conn.commit()
        conn.close()

        return render_template(
            "accept_admin.html",
            error="Invitation link has expired. Ask an admin to send a new invitation.",
            token=None
        )

    if request.method == "POST":

        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(password) < 8:
            conn.close()

            return render_template(
                "accept_admin.html",
                error="Password must contain at least 8 characters.",
                token=token
            )

        if password != confirm_password:
            conn.close()

            return render_template(
                "accept_admin.html",
                error="Passwords do not match.",
                token=token
            )

        password_hash = generate_password_hash(password)

        try:
            cursor.execute("""
                INSERT INTO admins (email, password)
                VALUES (?, ?)
            """, (email, password_hash))

            cursor.execute(
                "DELETE FROM admin_invitations WHERE token_hash = ?",
                (token_hash,)
            )

            conn.commit()
            conn.close()

            return render_template(
                "accept_admin.html",
                success="Admin account created successfully!",
                token=None
            )

        except sqlite3.IntegrityError:
            conn.close()

            return render_template(
                "accept_admin.html",
                error="This email is already registered.",
                token=None
            )

    conn.close()

    return render_template(
        "accept_admin.html",
        token=token
    )


# Admin dashboard
@app.route("/admin/dashboard")
def dashboard():

    if "admin" not in session:
        return redirect(url_for("admin"))

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, name, department, year, email
        FROM students
        ORDER BY name
    """)

    students = cursor.fetchall()
    total_students = len(students)

    cursor.execute("""
        SELECT COUNT(DISTINCT department)
        FROM students
    """)

    total_departments = cursor.fetchone()[0]

    conn.close()

    return render_template(
        "dashboard.html",
        students=students,
        total_students=total_students,
        total_departments=total_departments
    )


# Student dashboard
@app.route("/student/dashboard")
def student_dashboard():

    student_id = session.get("student_id")

    if not student_id:
        return redirect(url_for("student_login"))

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, name, department, year, email
        FROM students
        WHERE id = ?
    """, (student_id,))

    student = cursor.fetchone()

    if not student:
        conn.close()
        session.clear()
        return redirect(url_for("student_login"))

    # Get student marks
    cursor.execute("""
        SELECT subject, mark
        FROM marks
        WHERE student_id = ?
    """, (student_id,))

    marks = cursor.fetchall()

    # Get student attendance
    cursor.execute("""
        SELECT total, present
        FROM attendance
        WHERE student_id = ?
    """, (student_id,))

    attendance = cursor.fetchone()

    conn.close()

    return render_template(
        "student_dashboard.html",
        student=student,
        marks=marks,
        attendance=attendance
    )


# Student logout
@app.route("/student/logout")
def student_logout():

    session.clear()
    return redirect(url_for("student_login"))


# Add student marks
@app.route("/admin/add-marks", methods=["GET", "POST"])
def add_marks():

    if "admin" not in session:
        return redirect(url_for("admin"))

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, name
        FROM students
        ORDER BY name
    """)

    students = cursor.fetchall()

    if request.method == "POST":

        student_id = request.form.get("student_id", "").strip()
        subject = request.form.get("subject", "").strip()
        mark = request.form.get("mark", "").strip()

        if not all([student_id, subject, mark]):
            conn.close()

            return render_template(
                "add_marks.html",
                students=students,
                error="Please fill in all fields!"
            )

        # Check that selected student exists
        cursor.execute(
            "SELECT id FROM students WHERE id = ?",
            (student_id,)
        )

        if not cursor.fetchone():
            conn.close()

            return render_template(
                "add_marks.html",
                students=students,
                error="Please select a valid student."
            )

        try:
            mark = int(mark)

            if mark < 0 or mark > 100:
                raise ValueError

            cursor.execute("""
                INSERT INTO marks (student_id, subject, mark)
                VALUES (?, ?, ?)
                ON CONFLICT(student_id, subject)
                DO UPDATE SET mark = excluded.mark
            """, (student_id, subject, mark))

            conn.commit()
            conn.close()

            return render_template(
                "add_marks.html",
                students=students,
                message="Marks saved successfully!"
            )

        except ValueError:
            conn.close()

            return render_template(
                "add_marks.html",
                students=students,
                error="Enter valid marks between 0 and 100."
            )

    conn.close()

    return render_template(
        "add_marks.html",
        students=students
    )

# Update student attendance
@app.route("/admin/update-attendance", methods=["GET", "POST"])
def update_attendance():

    if "admin" not in session:
        return redirect(url_for("admin"))

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, name
        FROM students
        ORDER BY name
    """)

    students = cursor.fetchall()

    if request.method == "POST":

        student_id = request.form.get("student_id", "").strip()
        total = request.form.get("total", "").strip()
        present = request.form.get("present", "").strip()

        if not all([student_id, total, present]):
            conn.close()

            return render_template(
                "update_attendance.html",
                students=students,
                error="Please fill in all fields!"
            )

        try:
            total = int(total)
            present = int(present)

            if total < 0 or present < 0 or present > total:
                raise ValueError

            cursor.execute("""
                INSERT INTO attendance (student_id, total, present)
                VALUES (?, ?, ?)
                ON CONFLICT(student_id)
                DO UPDATE SET
                    total = excluded.total,
                    present = excluded.present
            """, (student_id, total, present))

            conn.commit()
            conn.close()

            return render_template(
                "update_attendance.html",
                students=students,
                message="Attendance saved successfully!"
            )

        except ValueError:
            conn.close()

            return render_template(
                "update_attendance.html",
                students=students,
                error="Enter valid attendance. Attended classes cannot exceed total classes."
            )

    conn.close()

    return render_template(
        "update_attendance.html",
        students=students
    )



# Add student
@app.route("/admin/add-student", methods=["GET", "POST"])
def add_student():

    if "admin" not in session:
        return redirect(url_for("admin"))

    if request.method == "POST":

        student_id = request.form.get("student_id", "").strip()
        name = request.form.get("name", "").strip()
        department = request.form.get("department", "").strip()
        year = request.form.get("year", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if not all([
            student_id, name, department,
            year, email, password
        ]):
            return render_template(
                "add_student.html",
                error="Please fill in all fields!"
            )

        if len(password) < 6:
            return render_template(
                "add_student.html",
                error="Password must contain at least 6 characters!"
            )

        hashed_password = generate_password_hash(password)

        conn = get_db()
        cursor = conn.cursor()

        try:
            cursor.execute("""
                INSERT INTO students
                (id, name, department, year, email, password)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                student_id,
                name,
                department,
                year,
                email,
                hashed_password
            ))

            conn.commit()
            conn.close()

            return redirect(url_for("dashboard"))

        except sqlite3.IntegrityError:

            conn.close()

            return render_template(
                "add_student.html",
                error="Student ID already exists. Please use another ID."
            )

    return render_template("add_student.html")


# Admin logout
@app.route("/admin/logout")
def admin_logout():

    session.clear()
    return redirect(url_for("admin"))


if __name__ == "__main__":
    create_admin_table()
    app.run(debug=True)
