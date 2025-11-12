from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_wtf.csrf import CSRFProtect
from models import db, bcrypt, User, FirstApp
from forms import LoginForm, RegistrationForm, PersonForm
from config import Config
import os
import sqlite3

# --- App setup ---
app = Flask(__name__)
app.config.from_object(Config)

# Initialize extensions
db.init_app(app)
bcrypt.init_app(app)
csrf = CSRFProtect(app)

# --- Custom Error Handlers (Secure Error Handling) ---
@app.errorhandler(400)
def bad_request_error(error):
    try:
        return render_template('errors/400.html'), 400
    except:
        return '<h1>400 - Bad Request</h1><p>The request could not be understood by the server.</p>', 400

@app.errorhandler(403)
def forbidden_error(error):
    try:
        return render_template('errors/403.html'), 403
    except:
        return '<h1>403 - Forbidden</h1><p>You don\'t have permission to access this resource.</p>', 403

@app.errorhandler(404)
def not_found_error(error):
    try:
        return render_template('errors/404.html'), 404
    except:
        return '<h1>404 - Page Not Found</h1><p>The page you are looking for does not exist.</p>', 404

@app.errorhandler(413)
def too_large_error(error):
    try:
        return render_template('errors/413.html'), 413
    except:
        return '<h1>413 - Payload Too Large</h1><p>The request entity is too large.</p>', 413

@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    try:
        return render_template('errors/500.html'), 500
    except:
        return '<h1>500 - Internal Server Error</h1><p>An unexpected error has occurred.</p>', 500

# --- Security Decorators ---
def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'danger')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def validate_input(data, max_length=255):
    """Sanitize input data"""
    if data:
        # Remove potentially dangerous characters
        data = data.strip()
        if len(data) > max_length:
            return None
        
        # Basic XSS prevention
        data = data.replace('<', '&lt;').replace('>', '&gt;')
        return data
    return data

# --- Routes ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    
    if form.validate_on_submit():
        # Secure parameterized query to prevent SQL injection
        user = User.query.filter_by(username=form.username.data).first()
        
        # Generic error message for security (don't reveal if user exists)
        if user is None or not user.check_password(form.password.data):
            flash('Invalid username or password', 'danger')
            return render_template('login.html', form=form)
        
        # Set secure session
        session['user_id'] = user.id
        session['username'] = user.username
        session.permanent = True
        
        flash('Login successful!', 'success')
        return redirect(url_for('index'))
    
    return render_template('login.html', form=form)

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    form = RegistrationForm()
    
    if form.validate_on_submit():
        # Create new user with hashed password
        new_user = User(
            username=form.username.data,
            email=form.email.data
        )
        new_user.set_password(form.password.data)
        
        try:
            db.session.add(new_user)
            db.session.commit()
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            db.session.rollback()
            flash('An error occurred during registration', 'danger')
    
    return render_template('signup.html', form=form)

@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out successfully.', 'info')
    return redirect(url_for('login'))

@app.route('/info')
def info():
    return render_template('info.html')

@app.route('/', methods=['GET', 'POST'])
@login_required
def index():
    form = PersonForm()
    
    if form.validate_on_submit():
        # Input is already validated by WTForms
        new_person = FirstApp(
            first_name=form.first_name.data,
            last_name=form.last_name.data or None,
            email=form.email.data or None,
            phone=form.phone.data or None,
            user_id=session['user_id']  # Associate with logged-in user
        )
        
        try:
            db.session.add(new_person)
            db.session.commit()
            flash('Record added successfully.', 'success')
            return redirect(url_for('index'))
        except Exception as e:
            db.session.rollback()
            flash('An error occurred while adding the record.', 'danger')
    
    # Secure parameterized query - only show records for logged-in user
    persons = FirstApp.query.filter_by(user_id=session['user_id']).order_by(FirstApp.id).all()
    return render_template('index.html', form=form, persons=persons)

@app.route('/update/<int:id>', methods=['GET', 'POST'])
@login_required
def update(id):
    # Ensure user can only update their own records (Principle of Least Privilege)
    person = FirstApp.query.filter_by(id=id, user_id=session['user_id']).first_or_404()
    form = PersonForm(obj=person)
    
    if form.validate_on_submit():
        person.first_name = form.first_name.data
        person.last_name = form.last_name.data or None
        person.email = form.email.data or None
        person.phone = form.phone.data or None
        
        try:
            db.session.commit()
            flash('Record updated successfully.', 'success')
            return redirect(url_for('index'))
        except Exception as e:
            db.session.rollback()
            flash('An error occurred while updating the record.', 'danger')
    
    return render_template('update.html', form=form, person=person)

@app.route('/delete/<int:id>', methods=['POST'])
@login_required
def delete(id):
    # Ensure user can only delete their own records
    person = FirstApp.query.filter_by(id=id, user_id=session['user_id']).first_or_404()
    
    try:
        db.session.delete(person)
        db.session.commit()
        flash('Record deleted successfully.', 'warning')
    except Exception as e:
        db.session.rollback()
        flash('An error occurred while deleting the record.', 'danger')
    
    return redirect(url_for('index'))

def init_database():
    """Initialize database and handle schema updates"""
    with app.app_context():
        # Create all tables
        db.create_all()
        
        # Check if we need to add columns
        try:
            test_user = User.query.filter_by(username='test').first()
        except Exception as e:
            if 'no such column' in str(e):
                print("Updating database schema...")
                conn = sqlite3.connect('instance/firstapp.db')
                cursor = conn.cursor()
                
                # Add missing columns if they don't exist
                cursor.execute("PRAGMA table_info(user)")
                columns = [column[1] for column in cursor.fetchall()]
                
                if 'email' not in columns:
                    cursor.execute("ALTER TABLE user ADD COLUMN email VARCHAR(120)")
                
                conn.commit()
                conn.close()
        

# Create instance folder and initialize database
if __name__ == '__main__':
    if not os.path.exists('instance'):
        os.makedirs('instance')
    
    init_database()
    app.run(debug=True)