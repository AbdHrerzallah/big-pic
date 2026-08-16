"""
Big Pic - Course Recommendation Platform
Main application file with SQLAlchemy Core and JWT authentication
"""

# ============ IMPORTS ============

from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from datetime import datetime, timedelta
from functools import wraps
import jwt
import os
from dotenv import load_dotenv

# Use passlib with pbkdf2 (no 72-byte limit)
from passlib.hash import pbkdf2_sha256

# SQLAlchemy Core imports
from sqlalchemy import (
    create_engine, MetaData, Table, Column, Integer, String, 
    DateTime, Text, ForeignKey, select, insert, update, delete,
    and_, or_, func
)
from sqlalchemy.sql import text

# ============ LOAD ENVIRONMENT ============

load_dotenv()

# ============ INITIALIZE FLASK APP ============

app = Flask(__name__)
app.config.from_object('config.Config')

# ============ DATABASE SETUP ============

# Create database engine
DATABASE_URL = app.config['DATABASE_URL']
engine = create_engine(DATABASE_URL, echo=app.config['DEBUG'])

# Create metadata object
metadata = MetaData()

# ============ DEFINE TABLES ============

# Table: Users (students)
users = Table(
    'users', metadata,
    Column('id', Integer, primary_key=True),
    Column('username', String(80), unique=True, nullable=False),
    Column('email', String(120), unique=True, nullable=False),
    Column('password_hash', String(200), nullable=False),
    Column('created_at', DateTime, default=datetime.utcnow)
)

# Table: Skills
skills = Table(
    'skills', metadata,
    Column('id', Integer, primary_key=True),
    Column('name', String(100), unique=True, nullable=False),
    Column('category', String(50))
)

# Table: User Skills (junction table)
user_skills = Table(
    'user_skills', metadata,
    Column('id', Integer, primary_key=True),
    Column('user_id', Integer, ForeignKey('users.id', ondelete='CASCADE'), nullable=False),
    Column('skill_id', Integer, ForeignKey('skills.id', ondelete='CASCADE'), nullable=False),
    Column('proficiency', Integer, default=1)
)

# Table: Courses
courses = Table(
    'courses', metadata,
    Column('id', Integer, primary_key=True),
    Column('title', String(200), nullable=False),
    Column('description', Text),
    Column('instructor', String(100)),
    Column('level', String(50)),
    Column('category', String(50)),
    Column('created_at', DateTime, default=datetime.utcnow)
)

# Table: Course Requirements (junction table)
course_requirements = Table(
    'course_requirements', metadata,
    Column('id', Integer, primary_key=True),
    Column('course_id', Integer, ForeignKey('courses.id', ondelete='CASCADE'), nullable=False),
    Column('skill_id', Integer, ForeignKey('skills.id', ondelete='CASCADE'), nullable=False),
    Column('required_level', Integer, default=1)
)

# Table: Enrollments
enrollments = Table(
    'enrollments', metadata,
    Column('id', Integer, primary_key=True),
    Column('user_id', Integer, ForeignKey('users.id', ondelete='CASCADE'), nullable=False),
    Column('course_id', Integer, ForeignKey('courses.id', ondelete='CASCADE'), nullable=False),
    Column('enrolled_at', DateTime, default=datetime.utcnow),
    Column('status', String(20), default='enrolled')
)

# ============ DATABASE HELPER FUNCTIONS ============

def get_db_connection():
    """Get a database connection"""
    return engine.connect()

def execute_query(query, params=None):
    """Execute a query and return results"""
    with get_db_connection() as conn:
        if params:
            result = conn.execute(query, params)
        else:
            result = conn.execute(query)
        conn.commit()
        return result

def fetch_one(query, params=None):
    """Fetch a single row"""
    with get_db_connection() as conn:
        if params:
            result = conn.execute(query, params)
        else:
            result = conn.execute(query)
        return result.fetchone()

def fetch_all(query, params=None):
    """Fetch all rows"""
    with get_db_connection() as conn:
        if params:
            result = conn.execute(query, params)
        else:
            result = conn.execute(query)
        return result.fetchall()

# ============ USER HELPER FUNCTIONS ============

def get_user_by_id(user_id):
    """Get a user by ID"""
    query = select(users).where(users.c.id == user_id)
    result = fetch_one(query)
    if result:
        return dict(result._mapping)
    return None

def get_user_by_username(username):
    """Get a user by username"""
    query = select(users).where(users.c.username == username)
    result = fetch_one(query)
    if result:
        return dict(result._mapping)
    return None

def get_user_by_email(email):
    """Get a user by email"""
    query = select(users).where(users.c.email == email)
    result = fetch_one(query)
    if result:
        return dict(result._mapping)
    return None

def get_user_skills(user_id):
    """Get all skills for a user"""
    query = text("""
        SELECT s.name, s.category, us.proficiency
        FROM user_skills us
        JOIN skills s ON us.skill_id = s.id
        WHERE us.user_id = :user_id
    """)
    results = fetch_all(query, {"user_id": user_id})
    return [dict(row._mapping) for row in results]

def get_user_skill_names(user_id):
    """Get just the skill names for a user"""
    skills_list = get_user_skills(user_id)
    return [skill['name'] for skill in skills_list]

def get_course_skills(course_id):
    """Get all required skills for a course"""
    query = text("""
        SELECT s.name, s.category, cr.required_level
        FROM course_requirements cr
        JOIN skills s ON cr.skill_id = s.id
        WHERE cr.course_id = :course_id
    """)
    results = fetch_all(query, {"course_id": course_id})
    return [dict(row._mapping) for row in results]

def get_course_skill_names(course_id):
    """Get just the skill names required for a course"""
    skills_list = get_course_skills(course_id)
    return [skill['name'] for skill in skills_list]

def get_all_courses():
    """Get all courses with their required skills"""
    query = select(courses)
    results = fetch_all(query)
    course_list = []
    
    for row in results:
        course = dict(row._mapping)
        course['required_skills'] = get_course_skill_names(course['id'])
        course_list.append(course)
    
    return course_list

def get_course_by_id(course_id):
    """Get a single course with its required skills"""
    query = select(courses).where(courses.c.id == course_id)
    result = fetch_one(query)
    if result:
        course = dict(result._mapping)
        course['required_skills'] = get_course_skill_names(course_id)
        return course
    return None

def get_all_skills():
    """Get all available skills"""
    query = select(skills)
    results = fetch_all(query)
    return [dict(row._mapping) for row in results]

# ============ PASSWORD FUNCTIONS ============

def hash_password(password):
    """Hash a password using PBKDF2 (no 72-byte limit)"""
    return pbkdf2_sha256.hash(password)

def verify_password(password, password_hash):
    """Verify a password against a hash."""
    if not password_hash:
        return False
    
    if password_hash.startswith(('$2b$', '$2a$', '$2y$')):
        try:
            import bcrypt as bcrypt_lib
            return bcrypt_lib.checkpw(password.encode('utf-8'), password_hash.encode('utf-8'))
        except Exception as e:
            print(f"bcrypt verify error: {e}")
            return False
    else:
        try:
            return pbkdf2_sha256.verify(password, password_hash)
        except Exception as e:
            print(f"pbkdf2 verify error: {e}")
            return False

# ============ USER MANAGEMENT FUNCTIONS ============

def create_user(username, email, password):
    """Create a new user with hashed password"""
    password_hash = hash_password(password)
    
    query = insert(users).values(
        username=username,
        email=email,
        password_hash=password_hash
    )
    result = execute_query(query)
    return result.lastrowid

def add_user_skill(user_id, skill_id, proficiency=1):
    """Add a skill to a user"""
    query = insert(user_skills).values(
        user_id=user_id,
        skill_id=skill_id,
        proficiency=proficiency
    )
    execute_query(query)

def delete_user_skills(user_id):
    """Delete all skills for a user"""
    query = delete(user_skills).where(user_skills.c.user_id == user_id)
    execute_query(query)

def update_user_profile(user_id, username, email):
    """Update user profile"""
    query = update(users).where(users.c.id == user_id).values(
        username=username,
        email=email
    )
    execute_query(query)

# ============ COURSE MANAGEMENT FUNCTIONS ============

def create_course(title, description, instructor, level, category, required_skills):
    """Create a new course with required skills"""
    query = insert(courses).values(
        title=title,
        description=description,
        instructor=instructor,
        level=level,
        category=category
    )
    result = execute_query(query)
    course_id = result.lastrowid
    
    for skill_name in required_skills:
        skill_query = select(skills).where(skills.c.name == skill_name)
        skill_result = fetch_one(skill_query)
        
        if skill_result:
            skill = dict(skill_result._mapping)
            query = insert(course_requirements).values(
                course_id=course_id,
                skill_id=skill['id'],
                required_level=1
            )
            execute_query(query)
    
    return course_id

def update_course(course_id, title, description, instructor, level, category, required_skills):
    """Update an existing course"""
    query = update(courses).where(courses.c.id == course_id).values(
        title=title,
        description=description,
        instructor=instructor,
        level=level,
        category=category
    )
    execute_query(query)
    
    query = delete(course_requirements).where(course_requirements.c.course_id == course_id)
    execute_query(query)
    
    for skill_name in required_skills:
        skill_query = select(skills).where(skills.c.name == skill_name)
        skill_result = fetch_one(skill_query)
        
        if skill_result:
            skill = dict(skill_result._mapping)
            query = insert(course_requirements).values(
                course_id=course_id,
                skill_id=skill['id'],
                required_level=1
            )
            execute_query(query)
    
    return True

def delete_course(course_id):
    """Delete a course"""
    query = delete(course_requirements).where(course_requirements.c.course_id == course_id)
    execute_query(query)
    
    query = delete(courses).where(courses.c.id == course_id)
    execute_query(query)
    return True

# ============ AUTH DECORATORS ============

def token_required(f):
    """
    JWT token validation decorator.
    Wraps routes that require authentication.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')
        
        if not token:
            return jsonify({'error': 'Token is missing'}), 401
        
        try:
            token = token.split(' ')[1]
            
            data = jwt.decode(
                token, 
                app.config['JWT_SECRET_KEY'], 
                algorithms=['HS256']
            )
            
            user_id = data.get('user_id')
            current_user = get_user_by_id(user_id)
            
            if not current_user:
                return jsonify({'error': 'User not found'}), 401
            
            return f(current_user, *args, **kwargs)
            
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Token has expired'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Invalid token'}), 401
        except Exception as e:
            print(f"Token validation error: {e}")
            return jsonify({'error': str(e)}), 401
    
    return decorated

def get_user_from_token():
    """Helper to get user from request token without requiring authentication"""
    token = request.headers.get('Authorization')
    if not token:
        return None
    
    try:
        token = token.split(' ')[1]
        data = jwt.decode(
            token, 
            app.config['JWT_SECRET_KEY'], 
            algorithms=['HS256']
        )
        return get_user_by_id(data.get('user_id'))
    except Exception as e:
        print(f"Get user from token error: {e}")
        return None

# ============ THE MATCHMAKING ENGINE ============

def find_course_matches(student_skills, all_courses):
    """THE CORE MATCHING ALGORITHM"""
    matches = []
    student_skill_set = set(student_skills)
    
    for course in all_courses:
        course_required = set(course['required_skills'])
        
        if len(course_required) == 0:
            matches.append({
                'course': course,
                'match_score': 100,
                'missing_skills': []
            })
            continue
        
        has_skills = course_required.intersection(student_skill_set)
        match_score = (len(has_skills) / len(course_required)) * 100
        missing_skills = course_required - student_skill_set
        
        matches.append({
            'course': course,
            'match_score': round(match_score, 1),
            'missing_skills': list(missing_skills)
        })
    
    matches.sort(key=lambda x: x['match_score'], reverse=True)
    return matches

# ============ HTML ROUTES ============

@app.route('/')
def index():
    """Homepage - redirect to login"""
    return redirect(url_for('login_page'))

@app.route('/register')
def register_page():
    return render_template('register.html')

@app.route('/login')
def login_page():
    return render_template('login.html')

@app.route('/recommendations')
def recommendations_page():
    return render_template('recommendations.html')

@app.route('/courses')
def courses_page():
    return render_template('courses.html')

@app.route('/course/<int:course_id>')
def course_details_page(course_id):
    return render_template('course-details.html')

@app.route('/profile')
def profile_page():
    return render_template('profile.html')

@app.route('/manage-courses')
def manage_courses_page():
    return render_template('manage-courses.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login_page'))

# ============ API ROUTES ============

@app.route('/api/auth/register', methods=['POST'])
def register():
    try:
        data = request.get_json()
        username = data.get('username')
        email = data.get('email')
        password = data.get('password')
        skill_names = data.get('skills', [])
        
        if not username or not email or not password:
            return jsonify({'error': 'All fields are required'}), 400
        
        if get_user_by_username(username):
            return jsonify({'error': 'Username already exists'}), 400
        
        if get_user_by_email(email):
            return jsonify({'error': 'Email already registered'}), 400
        
        user_id = create_user(username, email, password)
        
        for skill_name in skill_names:
            query = select(skills).where(skills.c.name == skill_name)
            skill_result = fetch_one(query)
            
            if skill_result:
                skill = dict(skill_result._mapping)
                add_user_skill(user_id, skill['id'])
        
        user = get_user_by_id(user_id)
        
        return jsonify({
            'message': 'Student registered successfully!',
            'user': {
                'id': user['id'],
                'username': user['username'],
                'email': user['email'],
                'skills': get_user_skill_names(user_id)
            }
        }), 201
        
    except Exception as e:
        print(f"Registration error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/auth/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'error': 'Username and password required'}), 400
        
        user = get_user_by_username(username)
        
        if not user:
            return jsonify({'error': 'Invalid credentials'}), 401
        
        if not verify_password(password, user['password_hash']):
            return jsonify({'error': 'Invalid credentials'}), 401
        
        token = jwt.encode({
            'user_id': user['id'],
            'username': user['username'],
            'exp': datetime.utcnow() + app.config['JWT_ACCESS_TOKEN_EXPIRES']
        }, app.config['JWT_SECRET_KEY'], algorithm='HS256')
        
        return jsonify({
            'message': 'Login successful!',
            'token': token,
            'user': {
                'id': user['id'],
                'username': user['username'],
                'email': user['email'],
                'skills': get_user_skill_names(user['id'])
            }
        }), 200
        
    except Exception as e:
        print(f"Login error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/user/profile', methods=['GET'])
@token_required
def user_profile(current_user):
    try:
        skills = get_user_skill_names(current_user['id'])
        all_skills = get_all_skills()
        
        created_at = current_user.get('created_at')
        if created_at and hasattr(created_at, 'isoformat'):
            created_at = created_at.isoformat()
        elif created_at:
            created_at = str(created_at)
        else:
            created_at = None
        
        return jsonify({
            'user': {
                'id': current_user['id'],
                'username': current_user['username'],
                'email': current_user['email'],
                'created_at': created_at
            },
            'skills': skills,
            'all_skills': all_skills
        }), 200
    except Exception as e:
        print(f"Profile error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/user/skills', methods=['GET', 'POST'])
@token_required
def user_skills(current_user):
    if request.method == 'GET':
        try:
            skills = get_user_skill_names(current_user['id'])
            all_skills = get_all_skills()
            
            return jsonify({
                'skills': skills,
                'all_skills': all_skills
            })
        except Exception as e:
            print(f"GET skills error: {str(e)}")
            return jsonify({'error': str(e)}), 500
    
    elif request.method == 'POST':
        try:
            data = request.get_json()
            skill_names = data.get('skills', [])
            
            delete_user_skills(current_user['id'])
            
            for skill_name in skill_names:
                query = select(skills).where(skills.c.name == skill_name)
                skill_result = fetch_one(query)
                
                if skill_result:
                    skill = dict(skill_result._mapping)
                    add_user_skill(current_user['id'], skill['id'])
            
            return jsonify({
                'message': 'Skills updated successfully!',
                'skills': get_user_skill_names(current_user['id'])
            }), 200
            
        except Exception as e:
            print(f"POST skills error: {str(e)}")
            return jsonify({'error': str(e)}), 500

@app.route('/api/profile/update', methods=['PUT'])
@token_required
def update_profile(current_user):
    try:
        data = request.get_json()
        username = data.get('username')
        email = data.get('email')
        
        if not username or not email:
            return jsonify({'error': 'Username and email are required'}), 400
        
        existing_user = get_user_by_username(username)
        if existing_user and existing_user['id'] != current_user['id']:
            return jsonify({'error': 'Username already exists'}), 400
        
        existing_email = get_user_by_email(email)
        if existing_email and existing_email['id'] != current_user['id']:
            return jsonify({'error': 'Email already registered'}), 400
        
        update_user_profile(current_user['id'], username, email)
        
        updated_user = get_user_by_id(current_user['id'])
        
        return jsonify({
            'message': 'Profile updated successfully!',
            'user': {
                'id': updated_user['id'],
                'username': updated_user['username'],
                'email': updated_user['email']
            }
        }), 200
        
    except Exception as e:
        print(f"Update profile error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/courses', methods=['GET'])
@token_required
def api_courses(current_user):
    try:
        all_courses = get_all_courses()
        return jsonify({
            'courses': all_courses
        }), 200
    except Exception as e:
        print(f"Courses API error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/course/<int:course_id>', methods=['GET'])
@token_required
def api_course_details(current_user, course_id):
    try:
        course = get_course_by_id(course_id)
        if not course:
            return jsonify({'error': 'Course not found'}), 404
        
        return jsonify({
            'course': course
        }), 200
    except Exception as e:
        print(f"Course details API error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/recommendations', methods=['GET'])
@token_required
def api_recommendations(current_user):
    try:
        student_skills = get_user_skill_names(current_user['id'])
        all_courses = get_all_courses()
        matches = find_course_matches(student_skills, all_courses)
        
        return jsonify({
            'matches': matches,
            'student_skills': student_skills
        }), 200
    except Exception as e:
        print(f"Recommendations API error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/enroll', methods=['POST'])
@token_required
def enroll_course(current_user):
    try:
        data = request.get_json()
        course_id = data.get('course_id')
        
        if not course_id:
            return jsonify({'error': 'Course ID required'}), 400
        
        course = get_course_by_id(course_id)
        if not course:
            return jsonify({'error': 'Course not found'}), 404
        
        query = select(enrollments).where(
            and_(
                enrollments.c.user_id == current_user['id'],
                enrollments.c.course_id == course_id
            )
        )
        existing = fetch_one(query)
        
        if existing:
            return jsonify({'error': 'Already enrolled in this course'}), 400
        
        query = insert(enrollments).values(
            user_id=current_user['id'],
            course_id=course_id,
            status='enrolled'
        )
        execute_query(query)
        
        return jsonify({
            'message': f'Successfully enrolled in {course["title"]}'
        }), 201
        
    except Exception as e:
        print(f"Enroll error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/save-course', methods=['POST'])
@token_required
def save_course(current_user):
    try:
        data = request.get_json()
        course_id = data.get('course_id')
        
        if not course_id:
            return jsonify({'error': 'Course ID required'}), 400
        
        course = get_course_by_id(course_id)
        if not course:
            return jsonify({'error': 'Course not found'}), 404
        
        return jsonify({
            'message': f'Course "{course["title"]}" saved for later!'
        }), 200
        
    except Exception as e:
        print(f"Save course error: {str(e)}")
        return jsonify({'error': str(e)}), 500

# ============ COURSE MANAGEMENT API ROUTES ============

@app.route('/api/courses/create', methods=['POST'])
@token_required
def create_course_api(current_user):
    try:
        data = request.get_json()
        title = data.get('title')
        description = data.get('description')
        instructor = data.get('instructor')
        level = data.get('level')
        category = data.get('category')
        required_skills = data.get('required_skills', [])
        
        if not title or not description or not instructor or not level or not category:
            return jsonify({'error': 'All fields are required'}), 400
        
        course_id = create_course(title, description, instructor, level, category, required_skills)
        course = get_course_by_id(course_id)
        
        return jsonify({
            'message': 'Course created successfully!',
            'course': course
        }), 201
        
    except Exception as e:
        print(f"Create course error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/courses/<int:course_id>/update', methods=['PUT'])
@token_required
def update_course_api(current_user, course_id):
    try:
        data = request.get_json()
        title = data.get('title')
        description = data.get('description')
        instructor = data.get('instructor')
        level = data.get('level')
        category = data.get('category')
        required_skills = data.get('required_skills', [])
        
        if not title or not description or not instructor or not level or not category:
            return jsonify({'error': 'All fields are required'}), 400
        
        course = get_course_by_id(course_id)
        if not course:
            return jsonify({'error': 'Course not found'}), 404
        
        update_course(course_id, title, description, instructor, level, category, required_skills)
        updated_course = get_course_by_id(course_id)
        
        return jsonify({
            'message': 'Course updated successfully!',
            'course': updated_course
        }), 200
        
    except Exception as e:
        print(f"Update course error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/courses/<int:course_id>/delete', methods=['DELETE'])
@token_required
def delete_course_api(current_user, course_id):
    try:
        course = get_course_by_id(course_id)
        if not course:
            return jsonify({'error': 'Course not found'}), 404
        
        delete_course(course_id)
        
        return jsonify({
            'message': 'Course deleted successfully!'
        }), 200
        
    except Exception as e:
        print(f"Delete course error: {str(e)}")
        return jsonify({'error': str(e)}), 500

# ============ ERROR HANDLERS ============

@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Resource not found'}), 404

@app.errorhandler(500)
def internal_error(e):
    return jsonify({'error': 'Internal server error'}), 500

# ============ DATABASE INITIALIZATION ============

@app.cli.command('init-db')
def init_db():
    print('🗄️  Creating tables...')
    metadata.create_all(engine)
    print('✅ Tables created successfully!')
    
    query = select(skills)
    existing = fetch_all(query)
    
    if len(existing) == 0:
        print('🌱 Seeding skills...')
        
        ALL_SKILLS = [
            {'name': 'Python', 'category': 'Programming'},
            {'name': 'JavaScript', 'category': 'Programming'},
            {'name': 'HTML/CSS', 'category': 'Web Development'},
            {'name': 'React', 'category': 'Web Development'},
            {'name': 'Node.js', 'category': 'Web Development'},
            {'name': 'SQL', 'category': 'Database'},
            {'name': 'MongoDB', 'category': 'Database'},
            {'name': 'Machine Learning', 'category': 'AI/ML'},
            {'name': 'Data Analysis', 'category': 'Data Science'},
            {'name': 'Git', 'category': 'DevOps'},
            {'name': 'Docker', 'category': 'DevOps'},
            {'name': 'AWS', 'category': 'Cloud Computing'},
        ]
        
        for skill_data in ALL_SKILLS:
            query = insert(skills).values(
                name=skill_data['name'],
                category=skill_data['category']
            )
            execute_query(query)
        
        print('✅ Skills seeded successfully!')
        
        print('🌱 Seeding courses...')
        
        COURSES = [
            {
                'title': 'Python Programming Fundamentals',
                'description': 'Learn Python from scratch - perfect for beginners',
                'instructor': 'Dr. Sarah Johnson',
                'level': 'Beginner',
                'category': 'Programming',
                'required_skills': []
            },
            {
                'title': 'Web Development Bootcamp',
                'description': 'Full stack web development with HTML, CSS, JavaScript, and Node.js',
                'instructor': 'Mike Chen',
                'level': 'Intermediate',
                'category': 'Web Development',
                'required_skills': ['Python', 'Git']
            },
            {
                'title': 'Data Science with Python',
                'description': 'Learn data analysis, visualization, and machine learning',
                'instructor': 'Dr. Emily Rodriguez',
                'level': 'Intermediate',
                'category': 'Data Science',
                'required_skills': ['Python', 'SQL']
            },
            {
                'title': 'React Frontend Development',
                'description': 'Build modern web applications with React',
                'instructor': 'Alex Turner',
                'level': 'Intermediate',
                'category': 'Web Development',
                'required_skills': ['JavaScript', 'HTML/CSS']
            },
            {
                'title': 'Machine Learning A-Z',
                'description': 'Comprehensive machine learning course with Python',
                'instructor': 'Dr. James Park',
                'level': 'Advanced',
                'category': 'AI/ML',
                'required_skills': ['Python', 'Data Analysis', 'Machine Learning']
            },
            {
                'title': 'Database Design',
                'description': 'Learn database design and SQL',
                'instructor': 'Lisa Thompson',
                'level': 'Beginner',
                'category': 'Database',
                'required_skills': []
            },
            {
                'title': 'DevOps Fundamentals',
                'description': 'Learn Docker, CI/CD, and cloud deployment',
                'instructor': 'David Kim',
                'level': 'Intermediate',
                'category': 'DevOps',
                'required_skills': ['Git', 'Python']
            }
        ]
        
        for course_data in COURSES:
            query = insert(courses).values(
                title=course_data['title'],
                description=course_data['description'],
                instructor=course_data['instructor'],
                level=course_data['level'],
                category=course_data['category']
            )
            result = execute_query(query)
            course_id = result.lastrowid
            
            for skill_name in course_data['required_skills']:
                skill_query = select(skills).where(skills.c.name == skill_name)
                skill_result = fetch_one(skill_query)
                
                if skill_result:
                    skill = dict(skill_result._mapping)
                    query = insert(course_requirements).values(
                        course_id=course_id,
                        skill_id=skill['id'],
                        required_level=1
                    )
                    execute_query(query)
        
        print('✅ Courses seeded successfully!')
    else:
        print('⚠️  Skills already exist, skipping seed...')
    
    print('🎉 Database initialization complete!')

@app.cli.command('seed-demo-user')
def seed_demo_user():
    print('👤 Creating demo user...')
    
    demo_user = get_user_by_username('demo')
    if demo_user:
        print('⚠️  Demo user already exists!')
        return
    
    user_id = create_user('demo', 'demo@example.com', 'demo123')
    
    skill_names = ['Python', 'Git', 'SQL', 'JavaScript']
    for skill_name in skill_names:
        query = select(skills).where(skills.c.name == skill_name)
        skill_result = fetch_one(query)
        if skill_result:
            skill = dict(skill_result._mapping)
            add_user_skill(user_id, skill['id'])
    
    print(f'✅ Demo user created!')
    print(f'   Username: demo')
    print(f'   Password: demo123')
    print(f'   Skills: {", ".join(skill_names)}')

# ============ RUN APP ============

if __name__ == '__main__':
    app.run(debug=app.config['DEBUG'], host='0.0.0.0', port=5000)