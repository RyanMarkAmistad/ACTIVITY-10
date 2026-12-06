import os
from flask import Flask, render_template, redirect, url_for, request, flash
from flask_login import LoginManager, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from models import db, User, Student
from forms import RegisterForm, LoginForm, ProfileForm

app = Flask(__name__, instance_relative_config=True)
app.config['SECRET_KEY'] = 'my-secret-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(app.instance_path, 'app.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Upload directory and validation rules
UPLOAD_FOLDER = os.path.join(app.static_folder, 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024  # Optional: 5 MB upload cap

ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png'}
ALLOWED_MIME_TYPES = {'image/jpeg', 'image/png'}

db.init_app(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

def is_valid_image(file_storage):
    """Checks both file extension and MIME type."""
    filename = file_storage.filename
    if not filename or '.' not in filename:
        return False
    ext = filename.rsplit('.', 1)[1].lower()
    mime = file_storage.mimetype
    return (ext in ALLOWED_EXTENSIONS) and (mime in ALLOWED_MIME_TYPES)

# --- GENERAL & AUTH ROUTES ---

@app.route('/')
def home():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        if User.query.filter_by(email=form.email.data).first():
            flash('Email already registered.')
            return redirect(url_for('register'))
        hashed_pw = generate_password_hash(form.password.data)
        user = User(email=form.email.data, password=hashed_pw)
        db.session.add(user)
        db.session.commit()
        flash('Registration successful! Please log in.')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and check_password_hash(user.password, form.password.data):
            login_user(user)
            flash('Logged in successfully.')
            return redirect(url_for('dashboard'))
        flash('Invalid email or password.')
    return render_template('login.html', form=form)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.')
    return redirect(url_for('login'))

# --- PROFILE DASHBOARD ROUTE ---

@app.route('/dashboard', methods=['GET', 'POST'])
@login_required
def dashboard():
    # Ensure users can only update their own profile using current_user.id
    user = User.query.get_or_404(current_user.id)
    form = ProfileForm()

    if form.validate_on_submit():
        user.display_name = form.display_name.data.strip()

        uploaded_file = form.profile_pic.data
        if uploaded_file and uploaded_file.filename != '':
            # Check file extension and MIME type
            if not is_valid_image(uploaded_file):
                flash('Invalid file format or MIME type. Only .jpg, .jpeg, and .png are allowed.')
                return redirect(url_for('dashboard'))

            # Generate secure filename and prefix with current_user.id to prevent overwrites
            safe_name = secure_filename(uploaded_file.filename)
            unique_filename = f"user_{current_user.id}_{safe_name}"
            save_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)

            uploaded_file.save(save_path)
            user.image_filename = unique_filename

        db.session.commit()
        flash('Profile updated successfully!')
        return redirect(url_for('dashboard'))

    # Pre-populate the text field with the user's current display name on page load
    if request.method == 'GET':
        form.display_name.data = user.display_name

    return render_template('dashboard.html', user=user, form=form)

if __name__ == '__main__':
    os.makedirs(app.instance_path, exist_ok=True)
    with app.app_context():
        db.create_all()
    app.run(debug=True)