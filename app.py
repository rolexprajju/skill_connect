from flask import Flask, render_template, request, redirect, url_for, flash, session, send_from_directory, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
from pathlib import Path
import sqlite3, os

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / 'skillconnect.db'
UPLOAD_DIR = BASE_DIR / 'uploads'
UPLOAD_DIR.mkdir(exist_ok=True)
ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg', 'mp4', 'ppt', 'pptx', 'doc', 'docx', 'txt'}
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SKILLCONNECT_SECRET', 'change-this-secret-before-deployment')
app.config['MAX_CONTENT_LENGTH'] = 25 * 1024 * 1024
app.config['UPLOAD_FOLDER'] = str(UPLOAD_DIR)


def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA foreign_keys = ON')
    return con


def init_db():
    con = db()
    con.executescript('''
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('student','teacher','admin')),
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS courses (
      id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, category TEXT NOT NULL,
      description TEXT NOT NULL, teacher_id INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(teacher_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS enrollments (
      id INTEGER PRIMARY KEY AUTOINCREMENT, student_id INTEGER NOT NULL, course_id INTEGER NOT NULL,
      progress INTEGER DEFAULT 0 CHECK(progress BETWEEN 0 AND 100), UNIQUE(student_id,course_id),
      FOREIGN KEY(student_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(course_id) REFERENCES courses(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS materials (
      id INTEGER PRIMARY KEY AUTOINCREMENT, course_id INTEGER NOT NULL, title TEXT NOT NULL,
      filename TEXT NOT NULL, uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(course_id) REFERENCES courses(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS assignments (
      id INTEGER PRIMARY KEY AUTOINCREMENT, course_id INTEGER NOT NULL, title TEXT NOT NULL,
      details TEXT NOT NULL, due_date TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(course_id) REFERENCES courses(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS submissions (
      id INTEGER PRIMARY KEY AUTOINCREMENT, assignment_id INTEGER NOT NULL, student_id INTEGER NOT NULL,
      answer TEXT NOT NULL, submitted_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(assignment_id,student_id),
      FOREIGN KEY(assignment_id) REFERENCES assignments(id) ON DELETE CASCADE,
      FOREIGN KEY(student_id) REFERENCES users(id) ON DELETE CASCADE
    );
    ''')
    # Demo accounts are created only on first run.
    demo = [
      ('Administrator','admin@skillconnect.demo','Admin@123','admin'),
      ('Demo Teacher','teacher@skillconnect.demo','Teacher@123','teacher'),
      ('Demo Student','student@skillconnect.demo','Student@123','student')
    ]
    for name,email,password,role in demo:
        exists = con.execute('SELECT id FROM users WHERE email=?',(email,)).fetchone()
        if not exists:
            con.execute('INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)',
                        (name,email,generate_password_hash(password),role))
    teacher = con.execute("SELECT id FROM users WHERE email='teacher@skillconnect.demo'").fetchone()['id']
    if con.execute('SELECT COUNT(*) n FROM courses').fetchone()['n'] == 0:
        examples = [
          ('Python Programming','Programming','Learn Python fundamentals, variables, functions and projects.'),
          ('Web Development','Technology','Learn HTML, CSS and JavaScript to build responsive websites.'),
          ('Communication Skills','Personal Development','Build confidence in speaking, writing and presenting.')
        ]
        for title,category,description in examples:
            con.execute('INSERT INTO courses(title,category,description,teacher_id) VALUES(?,?,?,?)',
                        (title,category,description,teacher))
    con.commit(); con.close()


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get('user_id'):
            flash('Please log in to continue.', 'warning'); return redirect(url_for('login'))
        return fn(*args, **kwargs)
    return wrapper


def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            if session.get('role') not in roles: abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.',1)[1].lower() in ALLOWED_EXTENSIONS


@app.context_processor
def common():
    return {'current_user': session.get('name'), 'current_role': session.get('role')}


@app.route('/')
def index():
    con=db(); courses=con.execute('''SELECT c.*,u.name teacher_name,
      (SELECT COUNT(*) FROM enrollments e WHERE e.course_id=c.id) students
      FROM courses c JOIN users u ON u.id=c.teacher_id ORDER BY c.created_at DESC LIMIT 6''').fetchall(); con.close()
    return render_template('index.html', courses=courses)


@app.route('/register', methods=['GET','POST'])
def register():
    if request.method=='POST':
        name=request.form.get('name','').strip(); email=request.form.get('email','').strip().lower()
        password=request.form.get('password',''); role=request.form.get('role','student')
        if not name or not email or len(password)<8 or role not in ('student','teacher'):
            flash('Enter all details. Password must contain at least 8 characters.','danger')
        else:
            con=db()
            try:
                con.execute('INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)',
                            (name,email,generate_password_hash(password),role)); con.commit()
                flash('Account created. You can now log in.','success'); return redirect(url_for('login'))
            except sqlite3.IntegrityError: flash('That email address is already registered.','danger')
            finally: con.close()
    return render_template('register.html')


@app.route('/login', methods=['GET','POST'])
def login():
    if request.method=='POST':
        email=request.form.get('email','').strip().lower(); password=request.form.get('password','')
        con=db(); user=con.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone(); con.close()
        if user and check_password_hash(user['password'],password):
            session.clear(); session.update(user_id=user['id'],name=user['name'],role=user['role'])
            return redirect(url_for('dashboard'))
        flash('Incorrect email or password.','danger')
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear(); flash('You have been logged out.','success'); return redirect(url_for('index'))


@app.route('/dashboard')
@login_required
def dashboard():
    con=db(); role=session['role']; uid=session['user_id']
    if role=='student':
        courses=con.execute('''SELECT c.*,u.name teacher_name,e.progress,e.id enrollment_id FROM enrollments e
          JOIN courses c ON c.id=e.course_id JOIN users u ON u.id=c.teacher_id WHERE e.student_id=?''',(uid,)).fetchall()
        assignments=con.execute('''SELECT a.*,c.title course_title,s.id submission_id FROM assignments a
          JOIN courses c ON c.id=a.course_id JOIN enrollments e ON e.course_id=c.id AND e.student_id=?
          LEFT JOIN submissions s ON s.assignment_id=a.id AND s.student_id=? ORDER BY a.created_at DESC''',(uid,uid)).fetchall()
        con.close(); return render_template('student.html',courses=courses,assignments=assignments)
    if role=='teacher':
        courses=con.execute('''SELECT c.*,(SELECT COUNT(*) FROM enrollments e WHERE e.course_id=c.id) students
          FROM courses c WHERE teacher_id=? ORDER BY c.created_at DESC''',(uid,)).fetchall()
        con.close(); return render_template('teacher.html',courses=courses)
    stats={
      'students':con.execute("SELECT COUNT(*) FROM users WHERE role='student'").fetchone()[0],
      'teachers':con.execute("SELECT COUNT(*) FROM users WHERE role='teacher'").fetchone()[0],
      'courses':con.execute('SELECT COUNT(*) FROM courses').fetchone()[0],
      'enrollments':con.execute('SELECT COUNT(*) FROM enrollments').fetchone()[0]}
    users=con.execute('SELECT id,name,email,role,created_at FROM users ORDER BY created_at DESC').fetchall()
    courses=con.execute('SELECT c.*,u.name teacher_name FROM courses c JOIN users u ON u.id=c.teacher_id ORDER BY c.id DESC').fetchall()
    con.close(); return render_template('admin.html',stats=stats,users=users,courses=courses)


@app.route('/courses')
def courses():
    q=request.args.get('q','').strip(); con=db()
    courses=con.execute('''SELECT c.*,u.name teacher_name,(SELECT COUNT(*) FROM enrollments e WHERE e.course_id=c.id) students
      FROM courses c JOIN users u ON u.id=c.teacher_id WHERE c.title LIKE ? OR c.category LIKE ? ORDER BY c.created_at DESC''',
      (f'%{q}%',f'%{q}%')).fetchall(); con.close()
    return render_template('courses.html',courses=courses,q=q)


@app.route('/course/<int:course_id>')
def course_detail(course_id):
    con=db(); course=con.execute('SELECT c.*,u.name teacher_name FROM courses c JOIN users u ON u.id=c.teacher_id WHERE c.id=?',(course_id,)).fetchone()
    if not course: con.close(); abort(404)
    materials=con.execute('SELECT * FROM materials WHERE course_id=?',(course_id,)).fetchall()
    assignments=con.execute('SELECT * FROM assignments WHERE course_id=? ORDER BY created_at DESC',(course_id,)).fetchall()
    enrolled=False
    if session.get('role')=='student': enrolled=bool(con.execute('SELECT id FROM enrollments WHERE student_id=? AND course_id=?',(session['user_id'],course_id)).fetchone())
    con.close(); return render_template('course_detail.html',course=course,materials=materials,assignments=assignments,enrolled=enrolled)


@app.route('/enroll/<int:course_id>',methods=['POST'])
@role_required('student')
def enroll(course_id):
    con=db()
    if not con.execute('SELECT id FROM courses WHERE id=?',(course_id,)).fetchone(): con.close(); abort(404)
    try: con.execute('INSERT INTO enrollments(student_id,course_id) VALUES(?,?)',(session['user_id'],course_id)); con.commit(); flash('You enrolled successfully.','success')
    except sqlite3.IntegrityError: flash('You are already enrolled in this course.','info')
    con.close(); return redirect(url_for('course_detail',course_id=course_id))


@app.route('/teacher/course/new',methods=['GET','POST'])
@role_required('teacher')
def new_course():
    if request.method=='POST':
        title=request.form.get('title','').strip(); category=request.form.get('category','').strip(); description=request.form.get('description','').strip()
        if not title or not category or not description: flash('Please complete all fields.','danger')
        else:
            con=db(); con.execute('INSERT INTO courses(title,category,description,teacher_id) VALUES(?,?,?,?)',(title,category,description,session['user_id'])); con.commit(); con.close()
            flash('Course created.','success'); return redirect(url_for('dashboard'))
    return render_template('course_form.html')


@app.route('/teacher/course/<int:course_id>/delete',methods=['POST'])
@role_required('teacher','admin')
def delete_course(course_id):
    con=db(); course=con.execute('SELECT * FROM courses WHERE id=?',(course_id,)).fetchone()
    if not course: con.close(); abort(404)
    if session['role']=='teacher' and course['teacher_id']!=session['user_id']: con.close(); abort(403)
    con.execute('DELETE FROM courses WHERE id=?',(course_id,)); con.commit(); con.close(); flash('Course deleted.','success'); return redirect(url_for('dashboard'))


@app.route('/teacher/course/<int:course_id>/material',methods=['POST'])
@role_required('teacher')
def upload_material(course_id):
    con=db(); course=con.execute('SELECT id FROM courses WHERE id=? AND teacher_id=?',(course_id,session['user_id'])).fetchone()
    file=request.files.get('file'); title=request.form.get('title','').strip()
    if not course: con.close(); abort(403)
    if not file or not file.filename or not allowed_file(file.filename) or not title:
        con.close(); flash('Choose a supported file and enter a title.','danger'); return redirect(url_for('course_detail',course_id=course_id))
    filename=secure_filename(file.filename); stored=f"{session['user_id']}_{course_id}_{os.urandom(5).hex()}_{filename}"
    file.save(UPLOAD_DIR/stored); con.execute('INSERT INTO materials(course_id,title,filename) VALUES(?,?,?)',(course_id,title,stored)); con.commit(); con.close()
    flash('Study material uploaded.','success'); return redirect(url_for('course_detail',course_id=course_id))


@app.route('/uploads/<path:filename>')
@login_required
def uploaded_file(filename):
    con=db(); exists=con.execute('SELECT id FROM materials WHERE filename=?',(filename,)).fetchone(); con.close()
    if not exists: abort(404)
    return send_from_directory(app.config['UPLOAD_FOLDER'],filename,as_attachment=True)


@app.route('/teacher/course/<int:course_id>/assignment',methods=['POST'])
@role_required('teacher')
def create_assignment(course_id):
    title=request.form.get('title','').strip(); details=request.form.get('details','').strip(); due=request.form.get('due_date') or None
    con=db(); owned=con.execute('SELECT id FROM courses WHERE id=? AND teacher_id=?',(course_id,session['user_id'])).fetchone()
    if not owned: con.close(); abort(403)
    if title and details: con.execute('INSERT INTO assignments(course_id,title,details,due_date) VALUES(?,?,?,?)',(course_id,title,details,due)); con.commit(); flash('Assignment created.','success')
    else: flash('Enter the assignment title and instructions.','danger')
    con.close(); return redirect(url_for('course_detail',course_id=course_id))


@app.route('/assignment/<int:assignment_id>/submit',methods=['POST'])
@role_required('student')
def submit_assignment(assignment_id):
    answer=request.form.get('answer','').strip(); con=db()
    assignment=con.execute('SELECT * FROM assignments WHERE id=?',(assignment_id,)).fetchone()
    if not assignment: con.close(); abort(404)
    enrolled=con.execute('SELECT id FROM enrollments WHERE student_id=? AND course_id=?',(session['user_id'],assignment['course_id'])).fetchone()
    if not enrolled: con.close(); abort(403)
    if not answer: flash('Please enter your answer.','danger')
    else:
        con.execute('''INSERT INTO submissions(assignment_id,student_id,answer) VALUES(?,?,?)
          ON CONFLICT(assignment_id,student_id) DO UPDATE SET answer=excluded.answer,submitted_at=CURRENT_TIMESTAMP''',(assignment_id,session['user_id'],answer)); con.commit(); flash('Assignment submitted.','success')
    con.close(); return redirect(url_for('dashboard'))


@app.route('/progress/<int:course_id>',methods=['POST'])
@role_required('student')
def update_progress(course_id):
    try: progress=max(0,min(100,int(request.form.get('progress','0'))))
    except ValueError: progress=0
    con=db(); cur=con.execute('UPDATE enrollments SET progress=? WHERE course_id=? AND student_id=?',(progress,course_id,session['user_id']))
    con.commit(); con.close()
    if not cur.rowcount: abort(403)
    flash('Learning progress updated.','success'); return redirect(url_for('dashboard'))


@app.route('/admin/user/<int:user_id>/delete',methods=['POST'])
@role_required('admin')
def delete_user(user_id):
    if user_id==session['user_id']: flash('You cannot delete your own admin account.','danger'); return redirect(url_for('dashboard'))
    con=db(); con.execute('DELETE FROM users WHERE id=?',(user_id,)); con.commit(); con.close(); flash('User deleted.','success'); return redirect(url_for('dashboard'))


@app.errorhandler(403)
def forbidden(error): return render_template('error.html',code=403,message='You do not have permission to access this page.'),403

@app.errorhandler(404)
def not_found(error): return render_template('error.html',code=404,message='The requested page could not be found.'),404

@app.errorhandler(413)
def too_large(error): return render_template('error.html',code=413,message='File is too large. Maximum upload size is 25 MB.'),413

init_db()
if __name__=='__main__':
    app.run(debug=True)
