
# Smart Student Academic Management System (SSAMS)

A web-based application developed using Python and Flask to manage student academic information, marks, attendance, and administrator access.

## Features

### Admin Features
- Secure Admin Login
- Email OTP Verification
- Multiple Admin Accounts
- Admin Invitation System
- Add Student Details
- Enter and Update Student Marks
- Update Student Attendance
- View Student Information

### Student Features
- Student Login
- View Personal Details
- View Subject-wise Marks
- View Attendance Details
- View Attendance Percentage

## Technologies Used

- Python
- Flask
- SQLite
- HTML
- CSS
- Werkzeug Security
- SMTP Email Integration

## Project Structure

```text
Smart Student Academic Management System/
│
├── app.py
├── main.py
├── requirements.txt
├── .gitignore
│
├── templates/
│   ├── login.html
│   ├── admin.html
│   ├── dashboard.html
│   ├── add_student.html
│   ├── verify_otp.html
│   ├── invite_admin.html
│   ├── accept_admin.html
│   ├── student_dashboard.html
│   ├── add_marks.html
│   └── update_attendance.html
│
└── static/
    └── css/
        └── style.css

## Installation

1. Clone the repository:

   git clone YOUR_REPOSITORY_URL

2. Open the project folder.

3. Create a virtual environment:

   python -m venv .venv

4. Activate it on Windows:

   .venv\Scripts\activate

5. Install dependencies:

   pip install -r requirements.txt

## Environment Variables

Configure these environment variables before running the application:

- SSAMS_SECRET_KEY
- SSAMS_EMAIL
- SSAMS_APP_PASSWORD
- SSAMS_INITIAL_ADMIN_PASSWORD

The initial admin password is needed only when creating the first admin in a new database.

## Run the Application

python app.py

Open your browser:

http://127.0.0.1:5000/

Admin Login:

http://127.0.0.1:5000/admin

## Database

SQLite is used to store student information, marks, attendance, and admin accounts.

## Security

- Password hashing
- Admin email OTP verification
- Time-limited OTP
- Invitation token hashing
- Session-based authentication

## Author

Developed as a Python Internship Project.
