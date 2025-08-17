from flask import Flask, request, jsonify, render_template, redirect, url_for, flash, send_file, session
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from flask_jwt_extended import JWTManager, jwt_required, create_access_token, get_jwt_identity
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import os
import json
from datetime import datetime, timedelta
import bcrypt
import shutil # shutil 모듈 추가

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-change-this'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///app.db?timeout=20'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
    'pool_timeout': 20,
    'pool_recycle': -1,
    'pool_pre_ping': True
}
app.config['JWT_SECRET_KEY'] = 'jwt-secret-string'
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=24)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['EXE_FOLDER'] = 'exe_files'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Create upload directories
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['EXE_FOLDER'], exist_ok=True)
os.makedirs(os.path.join(app.config['UPLOAD_FOLDER'], 'backlink_data'), exist_ok=True)
os.makedirs(os.path.join(app.config['UPLOAD_FOLDER'], 'vpn'), exist_ok=True)

db = SQLAlchemy(app)
cors = CORS(app)
jwt = JWTManager(app)

# Database Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=False)
    points = db.Column(db.Integer, default=0)
    is_admin = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationships
    point_transactions = db.relationship('PointTransaction', backref='user', lazy=True)
    usage_logs = db.relationship('UsageLog', backref='user', lazy=True)
    config_files = db.relationship('ConfigFile', backref='user', lazy=True)

class ExeFile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text)
    filename = db.Column(db.String(100), nullable=False)
    image_url = db.Column(db.String(200))
    points_required = db.Column(db.Integer, nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationships
    usage_logs = db.relationship('UsageLog', backref='exe_file', lazy=True)

class PointTransaction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    amount = db.Column(db.Integer, nullable=False)  # positive for add, negative for deduct
    transaction_type = db.Column(db.String(50), nullable=False)  # 'purchase', 'admin_add', 'admin_deduct', 'usage'
    description = db.Column(db.String(200))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class UsageLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    exe_file_id = db.Column(db.Integer, db.ForeignKey('exe_file.id'), nullable=False)
    points_used = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class ConfigFile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    filename = db.Column(db.String(100), nullable=False)
    original_filename = db.Column(db.String(100), nullable=False)
    file_path = db.Column(db.String(200), nullable=False)
    file_size = db.Column(db.Integer)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

# Additional Models for JSON Management
class BacklinkTarget(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    data = db.Column(db.Text, nullable=False)  # JSON string
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class BacklinkKeyword(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    data = db.Column(db.Text, nullable=False)  # JSON string
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class BacklinkContent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    data = db.Column(db.Text, nullable=False)  # JSON string
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class VpnConfig(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    data = db.Column(db.Text, nullable=False)  # JSON string
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class VpnFile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    filename = db.Column(db.String(100), nullable=False)
    file_path = db.Column(db.String(200), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class SupportLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    question = db.Column(db.Text, nullable=False)
    ai_response = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

# Helper Functions
def hash_password(password):
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def check_password(password, hashed):
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def deduct_points(user, amount, description):
    if user.points >= amount:
        user.points -= amount
        transaction = PointTransaction(
            user_id=user.id,
            amount=-amount,
            transaction_type='usage',
            description=description
        )
        db.session.add(transaction)
        return True
    return False

def add_points(user, amount, description, transaction_type='admin_add'):
    user.points += amount
    transaction = PointTransaction(
        user_id=user.id,
        amount=amount,
        transaction_type=transaction_type,
        description=description
    )
    db.session.add(transaction)

# Routes
@app.route('/')
def index():
    exe_files = ExeFile.query.filter_by(is_active=True).all()
    return render_template('index.html', exe_files=exe_files)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')

        # Validation
        if not username or not email or not password:
            flash('모든 필드를 입력해주세요.', 'error')
            return render_template('register.html')

        if User.query.filter_by(username=username).first():
            flash('이미 존재하는 사용자명입니다.', 'error')
            return render_template('register.html')

        if User.query.filter_by(email=email).first():
            flash('이미 존재하는 이메일입니다.', 'error')
            return render_template('register.html')

        try:
            password_hash = hash_password(password)
            user = User(username=username, email=email, password_hash=password_hash)
            db.session.add(user)
            db.session.commit()

            flash('회원가입이 완료되었습니다!', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            db.session.rollback()
            flash('회원가입 중 오류가 발생했습니다.', 'error')
            print(f"Registration error: {e}")
            return render_template('register.html')

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        data = request.get_json() if request.is_json else request.form
        username = data.get('username')
        password = data.get('password')

        user = User.query.filter_by(username=username).first()

        if user and check_password(password, user.password_hash):
            access_token = create_access_token(identity=user.id)

            if request.is_json:
                return jsonify({
                    'access_token': access_token,
                    'user': {
                        'id': user.id,
                        'username': user.username,
                        'email': user.email,
                        'points': user.points,
                        'is_admin': user.is_admin
                    }
                })
            else:
                session['user_id'] = user.id
                session['access_token'] = access_token
                session['username'] = user.username
                session['user_points'] = user.points
                session['is_admin'] = user.is_admin
                return redirect(url_for('dashboard'))

        if request.is_json:
            return jsonify({'error': 'Invalid credentials'}), 401
        else:
            flash('Invalid credentials', 'error')

    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user = User.query.get(session['user_id'])
    if not user:
        return redirect(url_for('login'))

    if user.is_admin:
        return redirect(url_for('admin_dashboard'))

    exe_files = ExeFile.query.filter_by(is_active=True).all()
    config_files = ConfigFile.query.filter_by(user_id=user.id).all()

    return render_template('dashboard.html', user=user, exe_files=exe_files, config_files=config_files)

@app.route('/support')
def support():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    return render_template('support_chat.html')

@app.route('/admin_dashboard')
def admin_dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user = User.query.get(session['user_id'])
    if not user or not user.is_admin:
        return redirect(url_for('dashboard'))

    users = User.query.all()
    exe_files = ExeFile.query.all()

    return render_template('admin_dashboard.html', user=user, users=users, exe_files=exe_files)

@app.route('/exe_store')
def exe_store():
    exe_files = ExeFile.query.filter_by(is_active=True).all()
    return render_template('exe_store.html', exe_files=exe_files)

@app.route('/use_exe/<int:exe_id>')
def use_exe(exe_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user = User.query.get(session['user_id'])
    exe_file = ExeFile.query.get_or_404(exe_id)

    # Admin can use any exe file without point deduction
    if user.is_admin:
        usage_log = UsageLog(user_id=user.id, exe_file_id=exe_file.id, points_used=0)
        db.session.add(usage_log)
        db.session.commit()
        return send_file(os.path.join(app.config['EXE_FOLDER'], exe_file.filename), as_attachment=True)

    # Check if user has enough points
    if user.points < exe_file.points_required:
        flash('Insufficient points!', 'error')
        return redirect(url_for('exe_store'))

    # Deduct points and log usage
    if deduct_points(user, exe_file.points_required, f'Used {exe_file.name}'):
        usage_log = UsageLog(user_id=user.id, exe_file_id=exe_file.id, points_used=exe_file.points_required)
        db.session.add(usage_log)
        db.session.commit()

        return send_file(os.path.join(app.config['EXE_FOLDER'], exe_file.filename), as_attachment=True)

    flash('Error processing request', 'error')
    return redirect(url_for('exe_store'))

@app.route('/upload_config', methods=['POST'])
def upload_config():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if 'file' not in request.files:
        flash('No file selected', 'error')
        return redirect(url_for('dashboard'))

    file = request.files['file']
    if file.filename == '':
        flash('No file selected', 'error')
        return redirect(url_for('dashboard'))

    if file and file.filename.lower().endswith(('.txt', '.json', '.cfg', '.ini', '.conf')):
        filename = secure_filename(file.filename)
        user_folder = os.path.join(app.config['UPLOAD_FOLDER'], str(session['user_id']))
        os.makedirs(user_folder, exist_ok=True)

        file_path = os.path.join(user_folder, filename)
        file.save(file_path)

        config_file = ConfigFile(
            user_id=session['user_id'],
            filename=filename,
            original_filename=file.filename,
            file_path=file_path,
            file_size=os.path.getsize(file_path)
        )
        db.session.add(config_file)
        db.session.commit()

        flash('File uploaded successfully!', 'success')
    else:
        flash('Invalid file type. Only txt, json, cfg, ini, conf files are allowed.', 'error')

    return redirect(url_for('dashboard'))

@app.route('/download_config/<int:file_id>')
def download_config(file_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    config_file = ConfigFile.query.filter_by(id=file_id, user_id=session['user_id']).first_or_404()
    return send_file(config_file.file_path, as_attachment=True, download_name=config_file.original_filename)

@app.route('/delete_config/<int:file_id>')
def delete_config(file_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    config_file = ConfigFile.query.filter_by(id=file_id, user_id=session['user_id']).first_or_404()

    if os.path.exists(config_file.file_path):
        os.remove(config_file.file_path)

    db.session.delete(config_file)
    db.session.commit()

    flash('File deleted successfully!', 'success')
    return redirect(url_for('dashboard'))

# Admin API Routes
@app.route('/api/admin/add_points', methods=['POST'])
def admin_add_points():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    admin = User.query.get(session['user_id'])
    if not admin or not admin.is_admin:
        return jsonify({'error': 'Admin access required'}), 403

    data = request.get_json()
    user_id = data.get('user_id')
    amount = data.get('amount')
    description = data.get('description', 'Admin point addition')

    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404

    add_points(user, amount, description)
    db.session.commit()

    return jsonify({'message': 'Points added successfully', 'new_balance': user.points})

@app.route('/api/admin/deduct_points', methods=['POST'])
def admin_deduct_points():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    admin = User.query.get(session['user_id'])
    if not admin or not admin.is_admin:
        return jsonify({'error': 'Admin access required'}), 403

    data = request.get_json()
    user_id = data.get('user_id')
    amount = data.get('amount')
    description = data.get('description', 'Admin point deduction')

    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404

    user.points = max(0, user.points - amount)
    transaction = PointTransaction(
        user_id=user.id,
        amount=-amount,
        transaction_type='admin_deduct',
        description=description
    )
    db.session.add(transaction)
    db.session.commit()

    return jsonify({'message': 'Points deducted successfully', 'new_balance': user.points})

@app.route('/api/admin/add_exe', methods=['POST'])
def admin_add_exe():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    admin = User.query.get(session['user_id'])
    if not admin or not admin.is_admin:
        return jsonify({'error': 'Admin access required'}), 403

    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400

    file = request.files['file']
    name = request.form.get('name')
    description = request.form.get('description')
    points_required = int(request.form.get('points_required', 0))

    if file and file.filename.lower().endswith('.exe'):
        filename = secure_filename(file.filename)
        file_path = os.path.join(app.config['EXE_FOLDER'], filename)
        file.save(file_path)

        exe_file = ExeFile(
            name=name,
            description=description,
            filename=filename,
            points_required=points_required
        )
        db.session.add(exe_file)
        db.session.commit()

        return jsonify({'message': 'Exe file added successfully'})

    return jsonify({'error': 'Invalid file type'}), 400

# JSON Management API Routes
@app.route('/api/admin/backlink_targets', methods=['GET', 'POST', 'PUT', 'DELETE'])
def manage_backlink_targets():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    admin = User.query.get(session['user_id'])
    if not admin or not admin.is_admin:
        return jsonify({'error': 'Admin access required'}), 403

    if request.method == 'GET':
        targets = BacklinkTarget.query.all()
        return jsonify([{
            'id': t.id,
            'name': t.name,
            'data': json.loads(t.data),
            'created_at': t.created_at.isoformat(),
            'updated_at': t.updated_at.isoformat()
        } for t in targets])

    elif request.method == 'POST':
        data = request.get_json()
        target = BacklinkTarget(
            name=data['name'],
            data=json.dumps(data['data'])
        )
        db.session.add(target)
        db.session.commit()
        return jsonify({'message': 'Target created successfully', 'id': target.id})

    elif request.method == 'PUT':
        data = request.get_json()
        target = BacklinkTarget.query.get(data['id'])
        if target:
            target.name = data['name']
            target.data = json.dumps(data['data'])
            target.updated_at = datetime.utcnow()
            db.session.commit()
            return jsonify({'message': 'Target updated successfully'})
        return jsonify({'error': 'Target not found'}), 404

    elif request.method == 'DELETE':
        target_id = request.get_json()['id']
        target = BacklinkTarget.query.get(target_id)
        if target:
            db.session.delete(target)
            db.session.commit()
            return jsonify({'message': 'Target deleted successfully'})
        return jsonify({'error': 'Target not found'}), 404

@app.route('/api/admin/backlink_keywords', methods=['GET', 'POST', 'PUT', 'DELETE'])
def manage_backlink_keywords():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    admin = User.query.get(session['user_id'])
    if not admin or not admin.is_admin:
        return jsonify({'error': 'Admin access required'}), 403

    if request.method == 'GET':
        keywords = BacklinkKeyword.query.all()
        return jsonify([{
            'id': k.id,
            'name': k.name,
            'data': json.loads(k.data),
            'created_at': k.created_at.isoformat(),
            'updated_at': k.updated_at.isoformat()
        } for k in keywords])

    elif request.method == 'POST':
        data = request.get_json()
        keyword = BacklinkKeyword(
            name=data['name'],
            data=json.dumps(data['data'])
        )
        db.session.add(keyword)
        db.session.commit()
        return jsonify({'message': 'Keyword created successfully', 'id': keyword.id})

    elif request.method == 'PUT':
        data = request.get_json()
        keyword = BacklinkKeyword.query.get(data['id'])
        if keyword:
            keyword.name = data['name']
            keyword.data = json.dumps(data['data'])
            keyword.updated_at = datetime.utcnow()
            db.session.commit()
            return jsonify({'message': 'Keyword updated successfully'})
        return jsonify({'error': 'Keyword not found'}), 404

    elif request.method == 'DELETE':
        keyword_id = request.get_json()['id']
        keyword = BacklinkKeyword.query.get(keyword_id)
        if keyword:
            db.session.delete(keyword)
            db.session.commit()
            return jsonify({'message': 'Keyword deleted successfully'})
        return jsonify({'error': 'Keyword not found'}), 404

@app.route('/api/admin/backlink_content', methods=['GET', 'POST', 'PUT', 'DELETE'])
def manage_backlink_content():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    admin = User.query.get(session['user_id'])
    if not admin or not admin.is_admin:
        return jsonify({'error': 'Admin access required'}), 403

    if request.method == 'GET':
        contents = BacklinkContent.query.all()
        return jsonify([{
            'id': c.id,
            'name': c.name,
            'data': json.loads(c.data),
            'created_at': c.created_at.isoformat(),
            'updated_at': c.updated_at.isoformat()
        } for c in contents])

    elif request.method == 'POST':
        data = request.get_json()
        content = BacklinkContent(
            name=data['name'],
            data=json.dumps(data['data'])
        )
        db.session.add(content)
        db.session.commit()
        return jsonify({'message': 'Content created successfully', 'id': content.id})

    elif request.method == 'PUT':
        data = request.get_json()
        content = BacklinkContent.query.get(data['id'])
        if content:
            content.name = data['name']
            content.data = json.dumps(data['data'])
            content.updated_at = datetime.utcnow()
            db.session.commit()
            return jsonify({'message': 'Content updated successfully'})
        return jsonify({'error': 'Content not found'}), 404

    elif request.method == 'DELETE':
        content_id = request.get_json()['id']
        content = BacklinkContent.query.get(content_id)
        if content:
            db.session.delete(content)
            db.session.commit()
            return jsonify({'message': 'Content deleted successfully'})
        return jsonify({'error': 'Content not found'}), 404

@app.route('/api/admin/vpn_configs', methods=['GET', 'POST', 'PUT', 'DELETE'])
def manage_vpn_configs():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    admin = User.query.get(session['user_id'])
    if not admin or not admin.is_admin:
        return jsonify({'error': 'Admin access required'}), 403

    if request.method == 'GET':
        configs = VpnConfig.query.all()
        return jsonify([{
            'id': v.id,
            'name': v.name,
            'data': json.loads(v.data),
            'created_at': v.created_at.isoformat(),
            'updated_at': v.updated_at.isoformat()
        } for v in configs])

    elif request.method == 'POST':
        data = request.get_json()
        config = VpnConfig(
            name=data['name'],
            data=json.dumps(data['data'])
        )
        db.session.add(config)
        db.session.commit()
        return jsonify({'message': 'VPN config created successfully', 'id': config.id})

    elif request.method == 'PUT':
        data = request.get_json()
        config = VpnConfig.query.get(data['id'])
        if config:
            config.name = data['name']
            config.data = json.dumps(data['data'])
            config.updated_at = datetime.utcnow()
            db.session.commit()
            return jsonify({'message': 'VPN config updated successfully'})
        return jsonify({'error': 'VPN config not found'}), 404

    elif request.method == 'DELETE':
        config_id = request.get_json()['id']
        config = VpnConfig.query.get(config_id)
        if config:
            db.session.delete(config)
            db.session.commit()
            return jsonify({'message': 'VPN config deleted successfully'})
        return jsonify({'error': 'VPN config not found'}), 404

@app.route('/api/admin/vpn_files', methods=['GET', 'POST', 'DELETE'])
def manage_vpn_files():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    admin = User.query.get(session['user_id'])
    if not admin or not admin.is_admin:
        return jsonify({'error': 'Admin access required'}), 403

    if request.method == 'GET':
        files = VpnFile.query.all()
        return jsonify([{
            'id': f.id,
            'name': f.name,
            'filename': f.filename,
            'created_at': f.created_at.isoformat()
        } for f in files])

    elif request.method == 'POST':
        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400

        file = request.files['file']
        name = request.form.get('name', file.filename)

        if file and file.filename.lower().endswith('.ovpn'):
            filename = secure_filename(file.filename)
            vpn_folder = os.path.join(app.config['UPLOAD_FOLDER'], 'vpn')
            os.makedirs(vpn_folder, exist_ok=True)

            file_path = os.path.join(vpn_folder, filename)
            file.save(file_path)

            vpn_file = VpnFile(
                name=name,
                filename=filename,
                file_path=file_path
            )
            db.session.add(vpn_file)
            db.session.commit()

            return jsonify({'message': 'VPN file uploaded successfully', 'id': vpn_file.id})

        return jsonify({'error': 'Invalid file type. Only .ovpn files are allowed.'}), 400

    elif request.method == 'DELETE':
        file_id = request.get_json()['id']
        vpn_file = VpnFile.query.get(file_id)
        if vpn_file:
            if os.path.exists(vpn_file.file_path):
                os.remove(vpn_file.file_path)
            db.session.delete(vpn_file)
            db.session.commit()
            return jsonify({'message': 'VPN file deleted successfully'})
        return jsonify({'error': 'VPN file not found'}), 404

@app.route('/download_vpn/<int:file_id>')
def download_vpn(file_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    vpn_file = VpnFile.query.get_or_404(file_id)
    return send_file(vpn_file.file_path, as_attachment=True, download_name=vpn_file.filename)

@app.route('/uploads/backlink_data/<filename>')
def serve_backlink_json(filename):
    """Serve JSON files from uploads/backlink_data folder"""
    try:
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], 'backlink_data', filename)
        if os.path.exists(file_path) and filename.endswith('.json'):
            return send_file(file_path, mimetype='application/json')
        else:
            return jsonify({'error': 'File not found'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/support/chat', methods=['POST'])
def support_chat():
    """AI-powered automatic support response system"""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    data = request.get_json()
    user_question = data.get('question', '').strip()

    if not user_question:
        return jsonify({'error': '질문을 입력해주세요.'}), 400

    # AI 자동응답 로직
    ai_response = generate_ai_support_response(user_question)

    # 응답 로그 저장 (옵션)
    user = User.query.get(session['user_id'])
    support_log = SupportLog(
        user_id=user.id,
        question=user_question,
        ai_response=ai_response
    )
    db.session.add(support_log)
    db.session.commit()

    return jsonify({
        'response': ai_response,
        'timestamp': datetime.utcnow().isoformat()
    })

def generate_ai_support_response(question):
    """Generate AI response for support questions"""
    question_lower = question.lower()

    # 자주 묻는 질문들에 대한 응답
    faq_responses = {
        '포인트': '포인트는 소프트웨어 다운로드에 사용됩니다. 관리자에게 포인트 추가를 요청하시거나, 이벤트를 통해 얻으실 수 있습니다.',
        '다운로드': '소프트웨어 다운로드는 충분한 포인트가 있을 때 가능합니다. 소프트웨어 스토어에서 원하는 프로그램을 선택하세요.',
        '회원가입': '회원가입은 메인 페이지에서 가능합니다. 사용자명, 이메일, 비밀번호를 입력하여 가입하세요.',
        '로그인': '등록된 사용자명과 비밀번호로 로그인할 수 있습니다. 비밀번호를 잊으신 경우 관리자에게 문의하세요.',
        '백링크': '백링크 관련 기능은 관리자 전용입니다. JSON 파일 관리 및 타겟 사이트 설정이 가능합니다.',
        'vpn': 'VPN 파일은 관리자가 업로드한 .ovpn 파일을 다운로드하여 사용할 수 있습니다.',
        '업로드': '설정 파일(.txt, .json, .cfg, .ini, .conf)을 업로드할 수 있습니다. 대시보드에서 파일 관리가 가능합니다.',
        '관리자': '관리자 계정: admin / admin123 으로 로그인하여 관리 기능을 사용할 수 있습니다.',
        '지원': '기술지원이 필요하시면 이 채팅창을 통해 질문해주세요. AI가 자동으로 응답해드립니다.'
    }

    # 키워드 매칭으로 응답 생성
    for keyword, response in faq_responses.items():
        if keyword in question_lower:
            return response

    # 기본 응답
    if '어떻게' in question_lower or 'how' in question_lower:
        return '자세한 사용법은 다음과 같습니다:\n1. 회원가입 후 로그인\n2. 포인트 충전 (관리자 문의)\n3. 소프트웨어 스토어에서 다운로드\n4. 설정 파일 업로드/관리\n\n더 구체적인 질문이 있으시면 말씀해주세요.'

    elif '문제' in question_lower or '오류' in question_lower or 'error' in question_lower:
        return '문제가 발생하셨다면:\n1. 브라우저 새로고침 시도\n2. 로그아웃 후 재로그인\n3. 포인트 잔액 확인\n4. 파일 형식 확인 (.exe, .ovpn, .json 등)\n\n문제가 지속되면 구체적인 오류 메시지를 알려주세요.'

    else:
        return '안녕하세요! 자동 지원 시스템입니다.\n\n주요 기능:\n• 소프트웨어 다운로드\n• 포인트 관리\n• 파일 업로드/관리\n• VPN 파일 다운로드\n• 백링크 관리 (관리자)\n\n구체적인 질문을 해주시면 더 정확한 답변을 드릴 수 있습니다.'

# File rename route
@app.route('/api/admin/data_files/rename', methods=['POST'])
def rename_data_file():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    admin = User.query.get(session['user_id'])
    if not admin or not admin.is_admin:
        return jsonify({'error': 'Admin access required'}), 403

    data = request.get_json()
    old_filename = data.get('old_filename')
    new_filename = data.get('new_filename')

    if not old_filename or not new_filename:
        return jsonify({'error': 'Both old and new filenames are required'}), 400

    backlink_data_folder = os.path.join(app.config['UPLOAD_FOLDER'], 'backlink_data')
    old_file_path = os.path.join(backlink_data_folder, old_filename)
    new_file_path = os.path.join(backlink_data_folder, new_filename)

    # Check if old file exists
    if not os.path.exists(old_file_path):
        return jsonify({'error': 'Original file not found'}), 404

    # Check if new filename already exists
    if os.path.exists(new_file_path):
        return jsonify({'error': 'A file with that name already exists'}), 400

    # Validate file extensions are the same
    old_ext = old_filename.split('.')[-1].lower() if '.' in old_filename else ''
    new_ext = new_filename.split('.')[-1].lower() if '.' in new_filename else ''
    
    if old_ext != new_ext:
        return jsonify({'error': 'File extension cannot be changed'}), 400

    try:
        os.rename(old_file_path, new_file_path)
        return jsonify({'message': f'File renamed from {old_filename} to {new_filename}'})
    except Exception as e:
        return jsonify({'error': f'Failed to rename file: {str(e)}'}), 500

# Data File Management Routes (JSON and TXT files)
@app.route('/api/admin/data_files', methods=['GET', 'POST', 'PUT', 'DELETE'])
def manage_data_files():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    admin = User.query.get(session['user_id'])
    if not admin or not admin.is_admin:
        return jsonify({'error': 'Admin access required'}), 403

    backlink_data_folder = os.path.join(app.config['UPLOAD_FOLDER'], 'backlink_data')

    if request.method == 'GET':
        # List all JSON and TXT files in backlink_data folder
        files = []
        if os.path.exists(backlink_data_folder):
            for filename in os.listdir(backlink_data_folder):
                if filename.endswith(('.json', '.txt')):
                    file_path = os.path.join(backlink_data_folder, filename)
                    try:
                        with open(file_path, 'r', encoding='utf-8') as f:
                            content = f.read()

                        file_info = {
                            'name': filename,
                            'size': os.path.getsize(file_path),
                            'modified': datetime.fromtimestamp(os.path.getmtime(file_path)).isoformat(),
                        }

                        if filename.endswith('.json'):
                            try:
                                file_info['data'] = json.loads(content)
                            except json.JSONDecodeError:
                                file_info['content'] = content
                                file_info['error'] = 'Invalid JSON format'
                        else:
                            file_info['content'] = content

                        files.append(file_info)
                    except Exception as e:
                        files.append({
                            'name': filename,
                            'size': os.path.getsize(file_path) if os.path.exists(file_path) else 0,
                            'error': str(e)
                        })
        return jsonify(files)

    elif request.method == 'POST':
        # Create new file
        data = request.get_json()
        filename = data.get('filename')
        content = data.get('content')
        file_type = data.get('fileType', 'json')

        if not filename:
            return jsonify({'error': 'Filename is required'}), 400

        # Validate file extension
        if file_type == 'json' and not filename.endswith('.json'):
            return jsonify({'error': 'JSON files must have .json extension'}), 400
        elif file_type == 'txt' and not filename.endswith('.txt'):
            return jsonify({'error': 'Text files must have .txt extension'}), 400

        file_path = os.path.join(backlink_data_folder, filename)

        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                if file_type == 'json' and isinstance(content, (dict, list)):
                    json.dump(content, f, ensure_ascii=False, indent=2)
                else:
                    f.write(str(content))
            return jsonify({'message': f'{filename} saved successfully'})
        except Exception as e:
            return jsonify({'error': f'Failed to save file: {str(e)}'}), 500

    elif request.method == 'PUT':
        # Update existing file
        data = request.get_json()
        filename = data.get('filename')
        content = data.get('content')
        file_type = data.get('fileType', 'json')

        file_path = os.path.join(backlink_data_folder, filename)
        if not os.path.exists(file_path):
            return jsonify({'error': 'File not found'}), 404

        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                if file_type == 'json' and isinstance(content, (dict, list)):
                    json.dump(content, f, ensure_ascii=False, indent=2)
                else:
                    f.write(str(content))
            return jsonify({'message': f'{filename} updated successfully'})
        except Exception as e:
            return jsonify({'error': f'Failed to update file: {str(e)}'}), 500

    elif request.method == 'DELETE':
        filename = request.get_json().get('filename')
        file_path = os.path.join(backlink_data_folder, filename)

        if not os.path.exists(file_path):
            return jsonify({'error': 'File not found'}), 404

        try:
            os.remove(file_path)
            return jsonify({'message': f'{filename} deleted successfully'})
        except Exception as e:
            return jsonify({'error': f'Failed to delete file: {str(e)}'}), 500

# JSON File Management Routes for Backlink Target Management (kept for compatibility)
@app.route('/api/admin/json_files', methods=['GET', 'POST', 'PUT', 'DELETE'])
def manage_backlink_json_files():
    # This route is kept for backward compatibility but points to the same logic as manage_data_files for JSON files
    # You might want to refactor this if you have distinct logic for backlink targets vs general data files
    return manage_data_files()


@app.route('/api/admin/copy_attached_files', methods=['POST'])
def copy_attached_files():
    """Copy attached JSON files to backlink_data folder"""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    try:
        admin = User.query.get(session['user_id'])
        if not admin or not admin.is_admin:
            return jsonify({'error': 'Admin access required'}), 403

        attached_folder = 'attached_assets'
        backlink_data_folder = 'uploads/backlink_data'

        # Create backlink_data folder if it doesn't exist
        os.makedirs(backlink_data_folder, exist_ok=True)

        # Target filenames to look for
        target_files = {
            'sites.json': 'sites_',
            'login_sites.json': 'login_sites_',
            'site_success_methods.json': 'site_success_methods_',
            'site_configs.json': 'site_configs_'
        }

        copied_files = []
        errors = []

        if not os.path.exists(attached_folder):
            return jsonify({'error': f'첨부 파일 폴더를 찾을 수 없습니다: {attached_folder}'}), 404

        # List all files in attached folder for debugging
        attached_files_list = os.listdir(attached_folder)
        print(f"첨부 폴더의 파일들: {attached_files_list}")

        for target_filename, prefix in target_files.items():
            # Find files that start with the prefix
            matching_files = []
            for filename in attached_files_list:
                if filename.startswith(prefix) and filename.endswith('.json'):
                    matching_files.append(filename)

            print(f"{target_filename}에 대한 매칭 파일들: {matching_files}")

            if matching_files:
                # Use the most recent file (assuming timestamp in filename)
                source_file = max(matching_files)
                source_path = os.path.join(attached_folder, source_file)
                dest_path = os.path.join(backlink_data_folder, target_filename)

                try:
                    # Check if source file exists and is readable
                    if not os.path.exists(source_path):
                        errors.append(f'{target_filename}: 소스 파일을 찾을 수 없습니다 ({source_path})')
                        continue

                    # Copy file
                    shutil.copy2(source_path, dest_path)
                    copied_files.append(target_filename)
                    print(f"복사 성공: {source_file} → {target_filename}")

                except PermissionError as e:
                    errors.append(f'{target_filename}: 권한 오류 - {str(e)}')
                    print(f"권한 오류: {source_file}: {str(e)}")
                except Exception as e:
                    errors.append(f'{target_filename}: 복사 오류 - {str(e)}')
                    print(f"복사 오류: {source_file}: {str(e)}")
            else:
                errors.append(f'{target_filename}: 매칭되는 파일을 찾을 수 없습니다 (찾는 패턴: {prefix}*.json)')

        message = f'복사 완료: {len(copied_files)}개 파일'
        if errors:
            message += f', 오류: {len(errors)}개'

        return jsonify({
            'copied_files': copied_files,
            'errors': errors,
            'message': message,
            'attached_files_list': attached_files_list  # 디버깅용
        })

    except Exception as e:
        print(f"복사 함수 전체 오류: {str(e)}")
        return jsonify({'error': f'복사 중 오류가 발생했습니다: {str(e)}'}), 500

# Initialize database and create admin user function
def init_database():
    db.create_all()

    # Create admin user if not exists
    admin = User.query.filter_by(username='admin').first()
    if not admin:
        admin_password = hash_password('admin123')
        admin = User(
            username='admin',
            email='admin@example.com',
            password_hash=admin_password,
            is_admin=True,
            points=999999
        )
        db.session.add(admin)
        db.session.commit()
        print("Admin user created: username=admin, password=admin123")

def reset_database():
    """Reset all database tables and recreate with admin user only"""
    db.drop_all()
    db.create_all()

    # Create admin user
    admin_password = hash_password('admin123')
    admin = User(
        username='admin',
        email='admin@example.com',
        password_hash=admin_password,
        is_admin=True,
        points=999999
    )
    db.session.add(admin)
    db.session.commit()
    print("Database reset completed. Admin user created: username=admin, password=admin123")

if __name__ == '__main__':
    with app.app_context():
        # Use init_database() instead of reset_database() to preserve files
        # reset_database()  # Only use this when you want to completely reset
        init_database()

    app.run(host='0.0.0.0', port=5000, debug=True)