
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
        # Uncomment the line below to reset database
        reset_database()
        # init_database()
    
    app.run(host='0.0.0.0', port=5000, debug=True)
