import sqlite3
from flask import Flask, render_template_string, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os
import base64
import json
from functools import wraps

app = Flask(__name__)
app.secret_key = os.urandom(24)


# Database initialization
def init_db():
    conn = sqlite3.connect('inventory_sales.db')
    c = conn.cursor()

    # User table
    c.execute('''CREATE TABLE IF NOT EXISTS User (
        UserID INTEGER PRIMARY KEY AUTOINCREMENT,
        UserName TEXT UNIQUE NOT NULL,
        UserPassword TEXT NOT NULL,
        UserPosition TEXT CHECK(UserPosition IN ('Admin', 'User', 'Salesman', 'SuperUser')) NOT NULL
    )''')

    # LOGIN HISTORY TABLE - Req #2
    c.execute('''CREATE TABLE IF NOT EXISTS LoginHistory (
        HistoryID INTEGER PRIMARY KEY AUTOINCREMENT,
        UserID INTEGER,
        UserName TEXT,
        LoginTime DATETIME,
        LogoutTime DATETIME,
        FOREIGN KEY (UserID) REFERENCES User(UserID)
    )''')

    # Customer table
    c.execute('''CREATE TABLE IF NOT EXISTS Customer (
        CustID INTEGER PRIMARY KEY AUTOINCREMENT,
        CIDNum TEXT UNIQUE,
        Custname TEXT NOT NULL,
        ContactNo TEXT,
        City TEXT,
        RegisterDate DATE DEFAULT CURRENT_DATE
    )''')

    # Subcategory table
    c.execute('''CREATE TABLE IF NOT EXISTS Subcategory (
        SubcategoryID INTEGER PRIMARY KEY AUTOINCREMENT,
        SubcategoryName TEXT NOT NULL,
        CategoryID INTEGER
    )''')

    # Products table - added ImageData for product images Req #3
    c.execute('''CREATE TABLE IF NOT EXISTS Products (
        PrID INTEGER PRIMARY KEY AUTOINCREMENT,
        PrName TEXT NOT NULL,
        SupCategoryID INTEGER,
        Description TEXT,
        CostPrice REAL,
        SellPrice REAL,
        Discount REAL DEFAULT 0,
        VAT REAL DEFAULT 0,
        OpeningStock INTEGER DEFAULT 0,
        ImageData BLOB,
        ImageMime TEXT,
        FOREIGN KEY (SupCategoryID) REFERENCES Subcategory(SubcategoryID)
    )''')

    # SalesMan table
    c.execute('''CREATE TABLE IF NOT EXISTS SalesMan (
        SIDNum INTEGER PRIMARY KEY AUTOINCREMENT,
        SalesmanID TEXT UNIQUE,
        Gender TEXT,
        BirthDate DATE,
        ContactNoEmail TEXT,
        Commission REAL
    )''')

    # Supplier table
    c.execute('''CREATE TABLE IF NOT EXISTS Supplier (
        SupID INTEGER PRIMARY KEY AUTOINCREMENT,
        SupName TEXT NOT NULL,
        SupAddress TEXT,
        SupPhone TEXT,
        City TEXT
    )''')

    # Staff table
    c.execute('''CREATE TABLE IF NOT EXISTS Staff (
        StaffID INTEGER PRIMARY KEY AUTOINCREMENT,
        StaffName TEXT NOT NULL,
        Gender TEXT,
        Salary REAL,
        Hierdate DATE
    )''')

    # Invoice table
    c.execute('''CREATE TABLE IF NOT EXISTS Invoice (
        InvID INTEGER PRIMARY KEY AUTOINCREMENT,
        InvDate DATE DEFAULT CURRENT_DATE,
        CustomerID INTEGER,
        SalesmanID INTEGER,
        TaxAmount REAL,
        GrandTotal REAL,
        PaymentType TEXT,
        DeliveryMethod TEXT,
        FOREIGN KEY (CustomerID) REFERENCES Customer(CustID),
        FOREIGN KEY (SalesmanID) REFERENCES SalesMan(SIDNum)
    )''')

    # Invoice_Items table
    c.execute('''CREATE TABLE IF NOT EXISTS Invoice_Items (
        InvItemID INTEGER PRIMARY KEY AUTOINCREMENT,
        InvID INTEGER,
        PrID INTEGER,
        UnitPrice REAL,
        Quantity INTEGER,
        FOREIGN KEY (InvID) REFERENCES Invoice(InvID),
        FOREIGN KEY (PrID) REFERENCES Products(PrID)
    )''')

    # Add ImageData column if not exists (for existing DBs)
    try:
        c.execute('ALTER TABLE Products ADD COLUMN ImageData BLOB')
        c.execute('ALTER TABLE Products ADD COLUMN ImageMime TEXT')
    except:
        pass

    # Add DeliveryMethod to Invoice if not exists
    try:
        c.execute('ALTER TABLE Invoice ADD COLUMN DeliveryMethod TEXT')
    except:
        pass

    # Add DiscountAmount column to Invoice for per-sale discount
    try:
        c.execute('ALTER TABLE Invoice ADD COLUMN DiscountAmount REAL DEFAULT 0')
    except:
        pass

    # Create default admin user if not exists
    c.execute("SELECT * FROM User WHERE UserName = 'admin'")
    if not c.fetchone():
        hashed = generate_password_hash('admin123')
        c.execute("INSERT INTO User (UserName, UserPassword, UserPosition) VALUES (?, ?, ?)",
                  ('admin', hashed, 'Admin'))

    # Insert default subcategories if table is empty
    c.execute("SELECT COUNT(*) as cnt FROM Subcategory")
    if c.fetchone()[0] == 0:
        default_categories = [
            'عطور', 'ملابس', 'احزمة', 'احذية', 'حقائب',
            'اكسسوارات', 'مستحضرات تجميل', 'ساعات', 'نظارات', 'الكترونيات',
        ]
        for cat in default_categories:
            c.execute("INSERT INTO Subcategory (SubcategoryName) VALUES (?)", (cat,))

    conn.commit()
    conn.close()


# Database helper
def get_db():
    conn = sqlite3.connect('inventory_sales.db', timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA journal_mode=WAL')   # WAL mode prevents most lock errors
    conn.execute('PRAGMA busy_timeout=30000') # wait up to 30s instead of failing
    return conn


# Login required decorator
def login_required(f):
    @wraps(f)
    def wrap(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('store'))
        return f(*args, **kwargs)
    return wrap


# Admin required decorator
def admin_required(f):
    @wraps(f)
    def wrap(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first', 'danger')
            return redirect(url_for('store'))
        if session.get('user_position') != 'Admin':
            flash('Admin access required', 'danger')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return wrap


# Salesman/Admin/SuperUser required (blocks regular User)
def salesman_required(f):
    @wraps(f)
    def wrap(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first', 'danger')
            return redirect(url_for('store'))
        if session.get('user_position') not in ('Admin', 'Salesman', 'SuperUser'):
            flash('Access denied', 'danger')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return wrap

# ── Role helpers ─────────────────────────────────────────────────────────────
def is_admin():
    return session.get('user_position') == 'Admin'

def is_salesman_or_above():
    return session.get('user_position') in ('Admin', 'Salesman', 'SuperUser')

def is_user_only():
    return session.get('user_position') == 'User'

LOGIN_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Login - Inventory System</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); min-height: 100vh; display: flex; justify-content: center; align-items: center; }
        .container { background: white; padding: 40px; border-radius: 14px; box-shadow: 0 10px 40px rgba(0,0,0,0.25); width: 420px; }
        h2 { color: #333; margin-bottom: 8px; text-align: center; font-size: 24px; }
        .subtitle { text-align:center; color:#888; font-size:13px; margin-bottom:28px; }
        .form-group { margin-bottom: 20px; }
        label { display: block; margin-bottom: 5px; color: #555; font-weight: bold; font-size:14px; }
        input { width: 100%; padding: 11px 14px; border: 1.5px solid #ddd; border-radius: 8px; font-size: 14px; transition: border-color 0.2s; }
        input:focus { border-color: #667eea; outline: none; }
        .btn-login { width: 100%; padding: 13px; background: linear-gradient(135deg,#667eea,#764ba2); color: white; border: none; border-radius: 8px; cursor: pointer; font-size: 16px; font-weight: bold; transition: opacity 0.2s; margin-bottom: 14px; }
        .btn-login:hover { opacity: 0.9; }
        .divider { display:flex; align-items:center; gap:12px; margin: 6px 0 14px; color:#bbb; font-size:13px; }
        .divider::before, .divider::after { content:''; flex:1; height:1px; background:#eee; }
        .btn-register { width: 100%; padding: 12px; background: white; color: #667eea; border: 2px solid #667eea; border-radius: 8px; cursor: pointer; font-size: 15px; font-weight: bold; transition: all 0.2s; text-align:center; text-decoration:none; display:block; }
        .btn-register:hover { background: #f0f2ff; }
        .alert { padding: 10px; margin-bottom: 16px; border-radius: 6px; font-size:14px; }
        .alert-danger { background: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
        .alert-success { background: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
        .back-link { text-align:center; margin-top:18px; }
        .back-link a { color:#667eea; text-decoration:none; font-size:13px; }
        .back-link a:hover { text-decoration:underline; }
    </style>
</head>
<body>
    <div class="container">
        <h2>🔐 Login</h2>
        <p class="subtitle">Welcome back! Please sign in to continue</p>
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="alert alert-{{ category }}">{{ message }}</div>
                {% endfor %}
            {% endif %}
        {% endwith %}
        <form method="POST">
            <div class="form-group">
                <label>Username</label>
                <input type="text" name="username" placeholder="Enter your username" required>
            </div>
            <div class="form-group">
                <label>Password</label>
                <input type="password" name="password" placeholder="Enter your password" required>
            </div>
            <button type="submit" class="btn-login">Login →</button>
        </form>
        <div class="divider">or</div>
        <a href="/register" class="btn-register">✨ Create New Account</a>
        <div class="back-link">
            <a href="/">← Back to Store</a> &nbsp;|&nbsp;
            <span style="color:#bbb; font-size:12px;">Default: admin / admin123</span>
        </div>
    </div>
</body>
</html>
'''

REGISTER_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Create Account - Inventory System</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); min-height: 100vh; display: flex; justify-content: center; align-items: center; padding: 20px; }
        .container { background: white; padding: 40px; border-radius: 14px; box-shadow: 0 10px 40px rgba(0,0,0,0.25); width: 440px; }
        h2 { color: #333; margin-bottom: 6px; text-align: center; font-size: 24px; }
        .subtitle { text-align:center; color:#888; font-size:13px; margin-bottom:28px; }
        .form-group { margin-bottom: 18px; }
        label { display: block; margin-bottom: 5px; color: #555; font-weight: bold; font-size:14px; }
        input, select { width: 100%; padding: 11px 14px; border: 1.5px solid #ddd; border-radius: 8px; font-size: 14px; transition: border-color 0.2s; font-family:inherit; }
        input:focus, select:focus { border-color: #667eea; outline: none; }
        .btn-register { width: 100%; padding: 13px; background: linear-gradient(135deg,#667eea,#764ba2); color: white; border: none; border-radius: 8px; cursor: pointer; font-size: 16px; font-weight: bold; transition: opacity 0.2s; margin-bottom:14px; }
        .btn-register:hover { opacity: 0.9; }
        .divider { display:flex; align-items:center; gap:12px; margin: 6px 0 14px; color:#bbb; font-size:13px; }
        .divider::before, .divider::after { content:''; flex:1; height:1px; background:#eee; }
        .btn-login { width: 100%; padding: 12px; background: white; color: #667eea; border: 2px solid #667eea; border-radius: 8px; cursor: pointer; font-size: 15px; font-weight: bold; transition: all 0.2s; text-align:center; text-decoration:none; display:block; }
        .btn-login:hover { background: #f0f2ff; }
        .alert { padding: 10px 14px; margin-bottom: 16px; border-radius: 6px; font-size:14px; }
        .alert-danger { background: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
        .alert-success { background: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
        .password-hint { font-size:12px; color:#aaa; margin-top:4px; }
        .back-link { text-align:center; margin-top:18px; }
        .back-link a { color:#667eea; text-decoration:none; font-size:13px; }
        .back-link a:hover { text-decoration:underline; }
        .strength-bar { height:4px; border-radius:4px; margin-top:6px; transition: width 0.3s, background 0.3s; background:#eee; }
        .strength-fill { height:100%; border-radius:4px; transition: width 0.4s, background 0.4s; width:0; }
    </style>
</head>
<body>
    <div class="container">
        <h2>✨ Create Account</h2>
        <p class="subtitle">Join us! Fill in the details below to register</p>
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="alert alert-{{ category }}">{{ message }}</div>
                {% endfor %}
            {% endif %}
        {% endwith %}
        <form method="POST" id="regForm">
            <div class="form-group">
                <label>Username *</label>
                <input type="text" name="username" placeholder="Choose a username" required minlength="3" id="usernameInput">
            </div>
            <div class="form-group">
                <label>Password *</label>
                <input type="password" name="password" placeholder="Create a strong password" required minlength="6" id="passInput">
                <div class="strength-bar"><div class="strength-fill" id="strengthFill"></div></div>
                <p class="password-hint" id="strengthLabel">At least 6 characters</p>
            </div>
            <div class="form-group">
                <label>Confirm Password *</label>
                <input type="password" name="confirm_password" placeholder="Repeat your password" required id="confirmInput">
            </div>
            <button type="submit" class="btn-register">✨ Create Account</button>
        </form>
        <div class="divider">Already have an account?</div>
        <a href="/login" class="btn-login">🔐 Login</a>
        <div class="back-link">
            <a href="/">← Back to Store</a>
        </div>
    </div>
    <script>
        const passInput = document.getElementById('passInput');
        const fill = document.getElementById('strengthFill');
        const label = document.getElementById('strengthLabel');
        passInput.addEventListener('input', function() {
            const v = this.value;
            let score = 0;
            if (v.length >= 6) score++;
            if (v.length >= 10) score++;
            if (/[A-Z]/.test(v)) score++;
            if (/[0-9]/.test(v)) score++;
            if (/[^A-Za-z0-9]/.test(v)) score++;
            const colors = ['#eee','#dc3545','#ff922b','#fab005','#20c997','#20c997'];
            const labels = ['','Weak','Fair','Good','Strong','Very Strong'];
            fill.style.width = (score * 20) + '%';
            fill.style.background = colors[score];
            label.textContent = labels[score] || 'At least 6 characters';
            label.style.color = colors[score];
        });

        document.getElementById('regForm').addEventListener('submit', function(e) {
            const p = document.getElementById('passInput').value;
            const c = document.getElementById('confirmInput').value;
            if (p !== c) {
                e.preventDefault();
                alert('Passwords do not match!');
            }
        });
    </script>
</body>
</html>
'''

# Req #7: smaller stats, bigger cards
DASHBOARD_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Dashboard - Inventory System</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #f4f4f4; }
        .navbar { background: #333; color: white; padding: 15px 30px; display: flex; justify-content: space-between; align-items: center; }
        .navbar h1 { font-size: 22px; }
        .navbar a { color: white; text-decoration: none; margin-left: 20px; }
        .navbar a:hover { color: #667eea; }
        .container { padding: 25px; max-width: 1400px; margin: 0 auto; }

        /* Req #7: smaller stats bar */
        .stats { display: flex; gap: 15px; margin-bottom: 25px; flex-wrap: wrap; }
        .stat-card {
            background: white;
            padding: 12px 20px;
            border-radius: 8px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.08);
            display: flex;
            align-items: center;
            gap: 12px;
            flex: 1;
            min-width: 160px;
        }
        .stat-icon { font-size: 28px; }
        .stat-info h3 { color: #667eea; font-size: 22px; line-height: 1; }
        .stat-info p { color: #888; font-size: 12px; margin-top: 2px; }

        /* Req #7: bigger menu cards */
        .menu-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 20px; }
        .menu-card {
            background: white;
            padding: 40px 30px;
            border-radius: 12px;
            box-shadow: 0 2px 12px rgba(0,0,0,0.1);
            text-align: center;
            cursor: pointer;
            transition: transform 0.3s, box-shadow 0.3s;
            text-decoration: none;
            display: block;
        }
        .menu-card:hover { transform: translateY(-6px); box-shadow: 0 8px 24px rgba(0,0,0,0.15); }
        .menu-card .icon { font-size: 56px; margin-bottom: 18px; display: block; }
        .menu-card h3 { color: #333; margin-bottom: 8px; font-size: 20px; }
        .menu-card p { color: #888; font-size: 14px; }

        .alert { padding: 15px; margin-bottom: 20px; border-radius: 5px; }
        .alert-success { background: #d4edda; color: #155724; }
        .section-title { font-size: 18px; font-weight: bold; color: #333; margin-bottom: 15px; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>📊 Inventory & Sales System</h1>
        <div>
            <span style="font-size:14px;">Welcome, {{ session.username }} ({{ session.user_position }})</span>
            <a href="{{ url_for('store') }}">🏪 Store</a>
            <a href="{{ url_for('logout') }}">Logout</a>
            {% if session.user_position == 'Admin' %}
            <a href="{{ url_for('login_history') }}">📋 History</a>
            {% endif %}
        </div>
    </div>
    <div class="container">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="alert alert-{{ category }}">{{ message }}</div>
                {% endfor %}
            {% endif %}
        {% endwith %}

        <div class="stats">
            <div class="stat-card">
                <span class="stat-icon">📦</span>
                <div class="stat-info">
                    <h3>{{ stats.products }}</h3>
                    <p>Products</p>
                </div>
            </div>
            <div class="stat-card">
                <span class="stat-icon">👥</span>
                <div class="stat-info">
                    <h3>{{ stats.customers }}</h3>
                    <p>Customers</p>
                </div>
            </div>
            <div class="stat-card">
                <span class="stat-icon">🧾</span>
                <div class="stat-info">
                    <h3>{{ stats.invoices }}</h3>
                    <p>Invoices</p>
                </div>
            </div>
            <div class="stat-card">
                <span class="stat-icon">💰</span>
                <div class="stat-info">
                    <h3>${{ "%.0f"|format(stats.revenue) }}</h3>
                    <p>Revenue</p>
                </div>
            </div>
        </div>

        <p class="section-title">Quick Access</p>
        <div class="menu-grid">
            <a href="{{ url_for('products') }}" class="menu-card">
                <span class="icon">📦</span>
                <h3>Products</h3>
                <p>Manage inventory</p>
            </a>
            <a href="{{ url_for('customers') }}" class="menu-card">
                <span class="icon">👥</span>
                <h3>Customers</h3>
                <p>Customer management</p>
            </a>
            <a href="{{ url_for('shop') }}" class="menu-card">
                <span class="icon">🛒</span>
                <h3>Shop / New Sale</h3>
                <p>Customer purchases & invoices</p>
            </a>
            <a href="{{ url_for('invoices') }}" class="menu-card">
                <span class="icon">🧾</span>
                <h3>Invoices</h3>
                <p>View all sales</p>
            </a>
            {% if session.user_position == 'Admin' %}
            <a href="{{ url_for('salesmen') }}" class="menu-card">
                <span class="icon">💼</span>
                <h3>Salesmen</h3>
                <p>Sales team</p>
            </a>
            {% endif %}
            {% if session.user_position == 'Admin' %}
            <a href="{{ url_for('analytics') }}" class="menu-card">
                <span class="icon">📈</span>
                <h3>Analytics</h3>
                <p>Charts & reports</p>
            </a>
            {% endif %}
            {% if session.user_position == 'Admin' %}
            <a href="{{ url_for('users') }}" class="menu-card">
                <span class="icon">🔐</span>
                <h3>Users</h3>
                <p>User management</p>
            </a>
            <a href="{{ url_for('login_history') }}" class="menu-card">
                <span class="icon">📋</span>
                <h3>Login History</h3>
                <p>Security audit log</p>
            </a>
            <a href="{{ url_for('restock') }}" class="menu-card">
                <span class="icon">🔄</span>
                <h3>إعادة التعبئة</h3>
                <p>تعبئة المخزون المنخفض</p>
            </a>
            <a href="{{ url_for('categories') }}" class="menu-card">
                <span class="icon">🏷️</span>
                <h3>الأقسام</h3>
                <p>إدارة أقسام المنتجات</p>
            </a>
            <a href="{{ url_for('manage_discounts') }}" class="menu-card" style="border: 2px solid #ff6b6b;">
                <span class="icon">🔥</span>
                <h3>الخصومات</h3>
                <p>تعديل خصومات المنتجات</p>
            </a>
            {% endif %}
        </div>

        {% if session.user_position == 'Admin' and low_stock %}
        <div style="margin-top:28px;">
            <p class="section-title" style="color:#dc3545;">⚠️ منتجات على وشك النفاذ (مخزون ≤ 5)</p>
            <div style="display:flex;flex-wrap:wrap;gap:12px;">
                {% for p in low_stock %}
                <div style="background:white;border-radius:10px;padding:14px 20px;box-shadow:0 2px 10px rgba(0,0,0,0.08);display:flex;align-items:center;gap:12px;border-right:4px solid #dc3545;min-width:200px;">
                    <span style="font-size:28px;">📦</span>
                    <div>
                        <div style="font-weight:bold;color:#333;font-size:14px;">{{ p.PrName }}</div>
                        <div style="font-size:13px;margin-top:2px;">
                            <span style="background:#f8d7da;color:#721c24;padding:2px 8px;border-radius:10px;font-weight:bold;">متبقي: {{ p.OpeningStock }}</span>
                        </div>
                    </div>
                </div>
                {% endfor %}
            </div>
        </div>
        {% endif %}
    </div>
</body>
</html>
'''

# Req #6: category + description shown in table; Req #3: product image
PRODUCTS_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Products</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #f4f4f4; }
        .navbar { background: #333; color: white; padding: 15px 30px; display: flex; justify-content: space-between; align-items: center; }
        .navbar a { color: white; text-decoration: none; margin-left: 20px; }
        .container { padding: 30px; max-width: 1400px; margin: 0 auto; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
        .btn { padding: 10px 20px; background: #667eea; color: white; border: none; border-radius: 5px; cursor: pointer; text-decoration: none; display: inline-block; font-size:14px; }
        .btn:hover { background: #5568d3; }
        .btn-danger { background: #dc3545; padding: 6px 12px; font-size: 13px; }
        .btn-danger:hover { background: #c82333; }
        table { width: 100%; background: white; border-radius: 10px; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,0.1); border-collapse: collapse; }
        th { background: #667eea; color: white; padding: 12px 15px; text-align: left; font-size: 14px; }
        td { padding: 10px 15px; border-bottom: 1px solid #eee; font-size: 14px; vertical-align: middle; }
        tr:hover { background: #f8f9fa; }
        .modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.5); z-index: 1000; overflow-y: auto; }
        .modal-content { background: white; margin: 40px auto; padding: 30px; width: 90%; max-width: 620px; border-radius: 10px; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; font-weight: bold; font-size: 14px; }
        input, select, textarea { width: 100%; padding: 9px; border: 1px solid #ddd; border-radius: 5px; font-size: 14px; }
        .close { float: right; font-size: 28px; cursor: pointer; line-height: 1; }
        .form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
        .prod-img { width: 50px; height: 50px; object-fit: cover; border-radius: 6px; }
        .no-img { width: 50px; height: 50px; background: #eee; border-radius: 6px; display: flex; align-items: center; justify-content: center; font-size: 22px; }
        .desc-cell { max-width: 180px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #555; }
        .alert { padding: 12px; margin-bottom: 15px; border-radius: 5px; }
        .alert-success { background: #d4edda; color: #155724; }
        .alert-danger { background: #f8d7da; color: #721c24; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>📦 Products</h1>
        <div>
            <a href="{{ url_for('dashboard') }}">Dashboard</a>
            <a href="{{ url_for('logout') }}">Logout</a>
        </div>
    </div>
    <div class="container">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}{% for category, message in messages %}
                <div class="alert alert-{{ category }}">{{ message }}</div>
            {% endfor %}{% endif %}
        {% endwith %}

        <div class="header">
            <h2>Product Management</h2>
            <button class="btn" onclick="document.getElementById('addModal').style.display='block'">+ Add Product</button>
        </div>

        <table>
            <tr>
                <th>Image</th>
                <th>ID</th>
                <th>Name</th>
                <th>Category</th>
                <th>Description</th>
                <th>Cost</th>
                <th>Price</th>
                <th>Stock</th>
                <th>Actions</th>
            </tr>
            {% for product in products %}
            <tr>
                <td>
                    {% if product.ImageData %}
                        <img src="data:{{ product.ImageMime }};base64,{{ product.ImageData }}" class="prod-img">
                    {% else %}
                        <div class="no-img">📦</div>
                    {% endif %}
                </td>
                <td>{{ product.PrID }}</td>
                <td><strong>{{ product.PrName }}</strong></td>
                <td>{{ product.SubcategoryName or '—' }}</td>
                <td class="desc-cell" title="{{ product.Description or '' }}">{{ product.Description or '—' }}</td>
                <td>${{ "%.2f"|format(product.CostPrice or 0) }}</td>
                <td>${{ "%.2f"|format(product.SellPrice or 0) }}</td>
                <td>
                    {{ product.OpeningStock }}
                    {% if product.OpeningStock <= 5 %}
                    <span style="background:#dc3545;color:white;font-size:11px;padding:2px 7px;border-radius:10px;font-weight:bold;margin-right:4px;">⚠️ على وشك النفاذ</span>
                    {% endif %}
                </td>
                <td>
                    <a href="{{ url_for('delete_product', id=product.PrID) }}" class="btn btn-danger" onclick="return confirm('Delete this product?')">Delete</a>
                </td>
            </tr>
            {% endfor %}
        </table>
    </div>

    <!-- Add Product Modal -->
    <div id="addModal" class="modal">
        <div class="modal-content">
            <span class="close" onclick="document.getElementById('addModal').style.display='none'">&times;</span>
            <h2 style="margin-bottom:20px;">Add New Product</h2>
            <form method="POST" action="{{ url_for('add_product') }}" enctype="multipart/form-data">
                <div class="form-group">
                    <label>Product Name *</label>
                    <input type="text" name="name" required>
                </div>
                <div class="form-row">
                    <div class="form-group">
                        <label>Category</label>
                        <select name="subcategory_id">
                            <option value="">-- Select Category --</option>
                            {% for sub in subcategories %}
                            <option value="{{ sub.SubcategoryID }}">{{ sub.SubcategoryName }}</option>
                            {% endfor %}
                        </select>
                    </div>
                    <div class="form-group">
                        <label>Opening Stock</label>
                        <input type="number" name="stock" value="0">
                    </div>
                </div>
                <div class="form-group">
                    <label>Description</label>
                    <textarea name="description" rows="3"></textarea>
                </div>
                <div class="form-row">
                    <div class="form-group">
                        <label>Cost Price *</label>
                        <input type="number" step="0.01" name="cost_price" required>
                    </div>
                    <div class="form-group">
                        <label>Sell Price *</label>
                        <input type="number" step="0.01" name="sell_price" required>
                    </div>
                </div>
                <div class="form-group">
                    <label>Product Image</label>
                    <input type="file" name="image" accept="image/*">
                </div>
                <button type="submit" class="btn" style="width:100%; padding:12px;">Add Product</button>
            </form>
        </div>
    </div>
</body>
</html>
'''

# ─── Routes ────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return redirect(url_for('store'))


# ── Public Store ─────────────────────────────────────────────────────────────

@app.route('/store')
def store():
    db = get_db()
    products_raw = db.execute('''
        SELECT p.*, s.SubcategoryName FROM Products p
        LEFT JOIN Subcategory s ON p.SupCategoryID = s.SubcategoryID
        WHERE p.OpeningStock > 0
        ORDER BY p.PrName
    ''').fetchall()
    discounts_raw = db.execute('''
        SELECT p.PrID, p.PrName, p.SellPrice, p.Discount, p.ImageData, p.ImageMime, s.SubcategoryName
        FROM Products p
        LEFT JOIN Subcategory s ON p.SupCategoryID = s.SubcategoryID
        WHERE p.Discount > 0 AND p.OpeningStock > 0
        ORDER BY p.Discount DESC
        LIMIT 8
    ''').fetchall()
    db.close()

    products = []
    for p in products_raw:
        d = dict(p)
        if d.get('ImageData'):
            d['ImageData'] = base64.b64encode(d['ImageData']).decode('utf-8')
        products.append(d)

    discounts = []
    for p in discounts_raw:
        d = dict(p)
        if d.get('ImageData'):
            d['img_b64'] = base64.b64encode(d['ImageData']).decode('utf-8')
        else:
            d['img_b64'] = None
        d['final_price'] = round((d['SellPrice'] or 0) * (1 - (d['Discount'] or 0) / 100), 2)
        discounts.append(d)

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>Our Store</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #f0f2f5; padding-bottom: 80px; }
        .navbar {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white; padding: 16px 40px;
            display: flex; justify-content: space-between; align-items: center;
            box-shadow: 0 4px 12px rgba(102,126,234,0.4);
        }
        .navbar h1 { font-size: 26px; letter-spacing: 1px; }
        .navbar-right { display: flex; align-items: center; gap: 16px; }
        .navbar a { color: white; text-decoration: none; font-size: 14px; }
        .navbar .login-btn {
            background: white; color: #667eea; border: none;
            padding: 8px 20px; border-radius: 20px; font-weight: bold;
            cursor: pointer; font-size: 14px; transition: all 0.2s;
        }
        .navbar .login-btn:hover { background: #f0f2ff; transform: translateY(-1px); }
        .logged-in-btn {
            background: rgba(255,255,255,0.2); color: white; border: 1.5px solid rgba(255,255,255,0.5);
            padding: 8px 20px; border-radius: 20px; font-size: 14px; cursor: pointer;
            transition: all 0.2s; text-decoration: none; display: inline-block;
        }
        .logged-in-btn:hover { background: rgba(255,255,255,0.3); }
        /* Bottom Navigation Bar */
        .bottom-nav {
            position: fixed; bottom: 0; left: 0; right: 0;
            background: white; display: flex; justify-content: space-around;
            padding: 8px 0 12px; box-shadow: 0 -2px 16px rgba(0,0,0,0.12);
            z-index: 1000;
        }
        .bottom-nav-item {
            display: flex; flex-direction: column; align-items: center;
            font-size: 11px; color: #888; cursor: pointer;
            text-decoration: none; gap: 4px; padding: 4px 12px;
            border-radius: 8px; transition: all 0.2s;
        }
        .bottom-nav-item:hover, .bottom-nav-item.active { color: #667eea; }
        .bottom-nav-item .nav-icon { font-size: 22px; }
        .bottom-nav-item.cart-nav { position: relative; }
        .cart-nav-badge {
            position: absolute; top: 0; right: 6px;
            background: #ff6b6b; color: white; border-radius: 50%;
            width: 18px; height: 18px; font-size: 11px; font-weight: bold;
            display: none; align-items: center; justify-content: center;
        }
        .hero {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white; text-align: center; padding: 40px 20px 50px;
        }
        .hero h2 { font-size: 32px; margin-bottom: 10px; }
        .hero p { font-size: 16px; opacity: 0.85; }
        .container { padding: 30px 40px; max-width: 1300px; margin: 0 auto; }
        .section-title { font-size: 22px; font-weight: bold; color: #333; margin-bottom: 24px; }

        /* Category Filter */
        .category-filter {
            display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 28px;
        }
        .cat-btn {
            padding: 8px 18px; border-radius: 20px; border: 1.5px solid #ddd;
            background: white; cursor: pointer; font-size: 13px; font-weight: bold;
            color: #555; transition: all 0.2s;
        }
        .cat-btn:hover, .cat-btn.active {
            background: linear-gradient(135deg,#667eea,#764ba2);
            color: white; border-color: transparent;
        }

        .products-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(230px, 1fr));
            gap: 24px;
        }
        .product-card {
            background: white; border-radius: 14px; overflow: hidden;
            box-shadow: 0 2px 12px rgba(0,0,0,0.08);
            transition: transform 0.3s, box-shadow 0.3s;
            display: flex; flex-direction: column;
        }
        .product-card.in-cart { border: 2px solid #667eea; }
        .product-card:hover { transform: translateY(-6px); box-shadow: 0 10px 30px rgba(0,0,0,0.14); }
        .product-img {
            width: 100%; height: 190px; object-fit: cover;
        }
        .product-no-img {
            width: 100%; height: 190px; background: linear-gradient(135deg, #f0f2ff, #e8ecff);
            display: flex; align-items: center; justify-content: center; font-size: 56px;
        }
        .product-info { padding: 18px; flex: 1; display: flex; flex-direction: column; }
        .product-category { font-size: 11px; color: #667eea; font-weight: bold; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 6px; }
        .product-name { font-size: 16px; font-weight: bold; color: #222; margin-bottom: 8px; }
        .product-desc { font-size: 13px; color: #777; flex: 1; margin-bottom: 12px; line-height: 1.5; }
        .product-footer { display: flex; justify-content: space-between; align-items: center; }
        .product-price { font-size: 20px; font-weight: bold; color: #667eea; }
        .product-stock { font-size: 12px; color: #888; }
        .add-btn {
            background: linear-gradient(135deg, #667eea, #764ba2);
            color: white; border: none; padding: 9px 18px;
            border-radius: 8px; font-weight: bold; cursor: pointer;
            font-size: 14px; transition: opacity 0.2s;
        }
        .add-btn:hover { opacity: 0.85; }
        .add-btn.added { background: linear-gradient(135deg,#28a745,#20c997); }
        .qty-ctrl { display:flex; align-items:center; gap:6px; }
        .qty-btn { background:#667eea; color:white; border:none; border-radius:5px; width:28px; height:28px; cursor:pointer; font-size:16px; }

        .cart-sidebar {
            position:fixed; right:0; top:0; bottom:0; width:360px;
            background:white; box-shadow:-4px 0 20px rgba(0,0,0,0.15);
            display:flex; flex-direction:column;
            transform:translateX(100%); transition:transform 0.3s; z-index:900;
        }
        .cart-sidebar.open { transform:translateX(0); }
        .cart-header { background:linear-gradient(135deg,#667eea,#764ba2); color:white; padding:20px; display:flex; justify-content:space-between; align-items:center; }
        .cart-header h2 { font-size:18px; }
        .cart-close { background:none; border:none; color:white; font-size:24px; cursor:pointer; }
        .cart-items-list { flex:1; overflow-y:auto; padding:16px; }
        .cart-item { display:flex; align-items:center; gap:10px; padding:10px 0; border-bottom:1px solid #eee; }
        .cart-item-thumb { width:48px; height:48px; border-radius:8px; object-fit:cover; flex-shrink:0; cursor:pointer; transition:transform 0.15s; }
        .cart-item-thumb:hover { transform:scale(1.08); }
        .cart-item-thumb-no { width:48px; height:48px; border-radius:8px; background:#f0f2ff; display:flex; align-items:center; justify-content:center; font-size:20px; flex-shrink:0; cursor:pointer; }
        .cart-item-name-link { cursor:pointer; text-decoration:none; color:inherit; }
        .cart-item-name-link:hover { color:#667eea; }

        /* Product Detail Modal */
        .prod-modal-overlay {
            display:none; position:fixed; inset:0;
            background:rgba(0,0,0,0.65); z-index:3000;
            justify-content:center; align-items:center;
            padding:16px;
        }
        .prod-modal-overlay.active { display:flex; }
        .prod-modal-box {
            background:white; border-radius:20px;
            width:95%; max-width:480px;
            box-shadow:0 24px 60px rgba(0,0,0,0.35);
            overflow:hidden; animation:popIn 0.25s ease;
            max-height:90vh; display:flex; flex-direction:column;
        }
        @keyframes popIn { from{transform:scale(0.88);opacity:0;} to{transform:scale(1);opacity:1;} }
        .prod-modal-img {
            width:100%; height:240px; object-fit:cover;
            flex-shrink:0;
        }
        .prod-modal-no-img {
            width:100%; height:200px;
            background:linear-gradient(135deg,#f0f2ff,#e0e5ff);
            display:flex; align-items:center; justify-content:center;
            font-size:80px; flex-shrink:0;
        }
        .prod-modal-body {
            padding:24px; overflow-y:auto; flex:1;
        }
        .prod-modal-cat {
            font-size:11px; color:#667eea; font-weight:bold;
            text-transform:uppercase; letter-spacing:1px; margin-bottom:6px;
        }
        .prod-modal-name {
            font-size:20px; font-weight:bold; color:#222; margin-bottom:8px;
        }
        .prod-modal-desc {
            font-size:14px; color:#666; line-height:1.6; margin-bottom:16px;
        }
        .prod-modal-price-row {
            display:flex; align-items:center; gap:12px; margin-bottom:18px; flex-wrap:wrap;
        }
        .prod-modal-price { font-size:26px; font-weight:bold; color:#667eea; }
        .prod-modal-price.discounted { color:#ee5a24; }
        .prod-modal-old { text-decoration:line-through; color:#aaa; font-size:16px; }
        .prod-modal-disc-badge {
            background:#ff6b6b; color:white; font-size:12px;
            padding:3px 10px; border-radius:12px; font-weight:bold;
        }
        .prod-modal-stock { font-size:13px; color:#888; margin-bottom:20px; }
        .prod-modal-qty-row {
            display:flex; align-items:center; gap:12px; margin-bottom:20px;
        }
        .prod-modal-qty-label { font-size:14px; font-weight:bold; color:#555; }
        .prod-modal-qty-ctrl { display:flex; align-items:center; gap:8px; }
        .prod-modal-qty-btn {
            background:linear-gradient(135deg,#667eea,#764ba2);
            color:white; border:none; border-radius:8px;
            width:34px; height:34px; font-size:18px;
            cursor:pointer; font-weight:bold; line-height:1;
        }
        .prod-modal-qty-val {
            font-size:18px; font-weight:bold; min-width:30px;
            text-align:center; color:#333;
        }
        .prod-modal-add-btn {
            width:100%; padding:15px;
            background:linear-gradient(135deg,#667eea,#764ba2);
            color:white; border:none; border-radius:12px;
            font-size:16px; font-weight:bold; cursor:pointer;
            transition:opacity 0.2s; display:flex; align-items:center;
            justify-content:center; gap:8px;
        }
        .prod-modal-add-btn:hover { opacity:0.88; }
        .prod-modal-add-btn.in-cart {
            background:linear-gradient(135deg,#28a745,#20c997);
        }
        .prod-modal-close {
            position:absolute; top:12px; right:14px;
            background:rgba(0,0,0,0.45); color:white; border:none;
            border-radius:50%; width:34px; height:34px; font-size:20px;
            cursor:pointer; z-index:10; line-height:1;
            display:flex; align-items:center; justify-content:center;
        }
        .prod-modal-wrapper { position:relative; }
        .cart-item-body { flex:1; min-width:0; }
        .cart-item-name { font-size:13px; font-weight:bold; color:#333; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
        .cart-item-price { font-size:12px; color:#667eea; font-weight:bold; }
        .remove-btn { background:none; border:none; color:#dc3545; cursor:pointer; font-size:18px; }
        .cart-footer-bar { padding:20px; border-top:2px solid #eee; }
        .cart-total { font-size:20px; font-weight:bold; margin-bottom:16px; color:#333; }
        .checkout-btn {
            width:100%; padding:16px;
            background:linear-gradient(135deg,#28a745,#20c997);
            color:white; border:none; border-radius:10px;
            font-size:17px; font-weight:bold; cursor:pointer;
            display:flex; align-items:center; justify-content:center; gap:8px;
            box-shadow:0 4px 16px rgba(40,167,69,0.4);
            transition:opacity 0.2s;
        }
        .checkout-btn:hover { opacity:0.92; }
        .overlay { display:none; position:fixed; inset:0; background:rgba(0,0,0,0.4); z-index:800; }
        .overlay.active { display:block; }

        /* Login Modal */
        .modal-overlay {
            display: none; position: fixed; top: 0; left: 0;
            width: 100%; height: 100%;
            background: rgba(0,0,0,0.55); z-index: 2000;
            justify-content: center; align-items: center;
        }
        .modal-overlay.active { display: flex; }
        .modal-box {
            background: white; border-radius: 16px; padding: 40px;
            width: 95%; max-width: 420px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            animation: fadeIn 0.25s ease;
        }
        @keyframes fadeIn { from { transform: scale(0.9); opacity: 0; } to { transform: scale(1); opacity: 1; } }
        .modal-header { text-align: center; margin-bottom: 28px; }
        .modal-header .lock-icon { font-size: 48px; margin-bottom: 10px; }
        .modal-header h2 { color: #333; font-size: 22px; }
        .modal-header p { color: #888; font-size: 14px; margin-top: 6px; }
        .form-group { margin-bottom: 18px; }
        .form-group label { display: block; margin-bottom: 6px; font-weight: bold; color: #555; font-size: 14px; }
        .form-group input {
            width: 100%; padding: 11px 14px; border: 1.5px solid #ddd;
            border-radius: 8px; font-size: 14px; transition: border-color 0.2s;
        }
        .form-group input:focus { border-color: #667eea; outline: none; }
        .login-submit {
            width: 100%; padding: 13px;
            background: linear-gradient(135deg, #667eea, #764ba2);
            color: white; border: none; border-radius: 8px;
            font-size: 16px; font-weight: bold; cursor: pointer; transition: opacity 0.2s;
        }
        .login-submit:hover { opacity: 0.9; }
        .modal-close {
            position: absolute; top: 14px; right: 18px; font-size: 26px;
            cursor: pointer; color: #aaa; background: none; border: none;
        }
        .modal-relative { position: relative; }
        .alert { padding: 10px 14px; border-radius: 6px; margin-bottom: 16px; font-size: 14px; }
        .alert-danger { background: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
        .alert-success { background: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
        .empty-state { text-align: center; padding: 80px 20px; color: #aaa; }
        .empty-state .icon { font-size: 72px; margin-bottom: 20px; }
        .empty-state h3 { font-size: 22px; margin-bottom: 8px; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>🛍️ ShopEase</h1>
        <div class="navbar-right">
            {% if session.get('user_id') %}
                <span style="font-size:13px; opacity:0.85;">👤 {{ session.username }} ({{ session.user_position }})</span>
                {% if session.user_position == 'Admin' %}
                <a href="{{ url_for('dashboard') }}" class="logged-in-btn">🏠 Dashboard</a>
                {% endif %}
                <a href="{{ url_for('logout') }}" class="logged-in-btn">Logout</a>
            {% else %}
                <a href="{{ url_for('login') }}" class="logged-in-btn">🔐 تسجيل الدخول</a>
                <a href="/register" style="background:white;color:#764ba2;border:none;padding:8px 20px;border-radius:20px;font-weight:bold;font-size:14px;text-decoration:none;transition:all 0.2s;">✨ إنشاء حساب</a>
            {% endif %}
        </div>
    </div>

    {% if discounts %}
    <!-- Animated discount ticker bar -->
    <div style="background:linear-gradient(90deg,#ff416c,#ff4b2b);color:white;overflow:hidden;padding:0;height:38px;display:flex;align-items:center;position:relative;box-shadow:0 2px 8px rgba(255,65,108,0.4);">
        <div style="background:rgba(0,0,0,0.2);padding:0 18px;height:100%;display:flex;align-items:center;white-space:nowrap;font-weight:bold;font-size:14px;letter-spacing:1px;z-index:1;flex-shrink:0;">
            🏷️ عروض &amp; خصومات
        </div>
        <div style="flex:1;overflow:hidden;height:100%;display:flex;align-items:center;">
            <div class="ticker-track" style="display:flex;align-items:center;gap:0;white-space:nowrap;animation:ticker 30s linear infinite;">
                {% for d in discounts %}
                <span style="padding:0 28px;font-size:14px;font-weight:bold;border-right:1px solid rgba(255,255,255,0.3);height:100%;display:inline-flex;align-items:center;gap:8px;">
                    <span style="background:rgba(255,255,255,0.25);padding:2px 10px;border-radius:12px;font-size:13px;">-{{ d.Discount|int }}%</span>
                    {{ d.PrName }}
                    <span style="opacity:0.75;font-size:12px;text-decoration:line-through;">${{ "%.2f"|format(d.SellPrice or 0) }}</span>
                    <span style="font-size:15px;">${{ "%.2f"|format((d.SellPrice or 0) * (1 - (d.Discount or 0)/100)) }}</span>
                </span>
                {% endfor %}
                {% for d in discounts %}
                <span style="padding:0 28px;font-size:14px;font-weight:bold;border-right:1px solid rgba(255,255,255,0.3);height:100%;display:inline-flex;align-items:center;gap:8px;">
                    <span style="background:rgba(255,255,255,0.25);padding:2px 10px;border-radius:12px;font-size:13px;">-{{ d.Discount|int }}%</span>
                    {{ d.PrName }}
                    <span style="opacity:0.75;font-size:12px;text-decoration:line-through;">${{ "%.2f"|format(d.SellPrice or 0) }}</span>
                    <span style="font-size:15px;">${{ "%.2f"|format((d.SellPrice or 0) * (1 - (d.Discount or 0)/100)) }}</span>
                </span>
                {% endfor %}
            </div>
        </div>
        {% if session.get('user_position') == 'Admin' %}
        <a href="{{ url_for('manage_discounts') }}" style="background:rgba(255,255,255,0.25);color:white;padding:4px 14px;border-radius:6px;font-size:13px;font-weight:bold;text-decoration:none;margin-left:12px;flex-shrink:0;white-space:nowrap;transition:background 0.2s;" onmouseover="this.style.background='rgba(255,255,255,0.4)'" onmouseout="this.style.background='rgba(255,255,255,0.25)'">✏️ إدارة الخصومات</a>
        {% endif %}
    </div>
    <style>
    @keyframes ticker {
        0%   { transform: translateX(0); }
        100% { transform: translateX(-50%); }
    }
    .ticker-track:hover { animation-play-state: paused; }
    </style>
    {% endif %}

    <div class="hero">
        <h2>🛒 تسوّق من أفضل المنتجات</h2>
        <p>اختر ما يعجبك وأضفه للسلة بسهولة</p>
    </div>

    <div class="container">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}{% for category, message in messages %}
                <div class="alert alert-{{ category }}">{{ message }}</div>
            {% endfor %}{% endif %}
        {% endwith %}

        <!-- Discount Strip - AliExpress Style -->
        {% if discounts %}
        <div style="background:#e8f5e9;border-radius:16px;padding:20px 24px;margin-bottom:28px;direction:rtl;" dir="rtl">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">
                <div style="display:flex;align-items:center;gap:10px;">
                    <span style="font-size:28px;">🔥</span>
                    <div>
                        <div style="font-size:18px;font-weight:bold;color:#c62828;">عروض اليوم</div>
                        <div style="font-size:12px;color:#888;">خصومات حصرية محدودة الوقت</div>
                    </div>
                </div>
                {% if session.get('user_position') == 'Admin' %}
                <a href="{{ url_for('manage_discounts') }}" style="font-size:13px;color:#667eea;text-decoration:none;border:1px solid #667eea;padding:5px 14px;border-radius:20px;">✏️ تعديل الخصومات</a>
                {% endif %}
            </div>
            <div style="display:flex;gap:12px;overflow-x:auto;padding-bottom:6px;scrollbar-width:thin;">
                {% for d in discounts %}
                <div onclick="openModal({{ d.PrID }})" style="min-width:140px;max-width:140px;background:white;border-radius:12px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.10);cursor:pointer;flex-shrink:0;transition:transform 0.2s;" onmouseover="this.style.transform='translateY(-4px)'" onmouseout="this.style.transform=''">
                    <!-- Badge -->
                    <div style="position:relative;">
                        {% if d.img_b64 %}
                        <img src="data:{{ d.ImageMime }};base64,{{ d.img_b64 }}" style="width:100%;height:110px;object-fit:cover;">
                        {% else %}
                        <div style="width:100%;height:110px;background:linear-gradient(135deg,#f0f2ff,#e8ecff);display:flex;align-items:center;justify-content:center;font-size:40px;">🛍️</div>
                        {% endif %}
                        <div style="position:absolute;top:6px;right:6px;background:#ff6b6b;color:white;font-size:10px;font-weight:bold;padding:2px 8px;border-radius:10px;">-{{ d.Discount|int }}%</div>
                    </div>
                    <div style="padding:8px 10px;">
                        <div style="font-size:12px;color:#333;font-weight:bold;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-bottom:4px;">{{ d.PrName }}</div>
                        <div style="font-size:14px;font-weight:bold;color:#c62828;">{{ d.final_price }} $</div>
                        <div style="font-size:11px;color:#aaa;text-decoration:line-through;">{{ "%.2f"|format(d.SellPrice) }} $</div>
                    </div>
                </div>
                {% endfor %}
            </div>
        </div>
        {% endif %}

        <!-- Category Filter -->
        {% if categories %}
        <div class="category-filter">
            <button class="cat-btn active" onclick="filterCat('all', this)">🏠 الكل</button>
            {% for cat in categories %}
            <button class="cat-btn" onclick="filterCat('{{ cat.SubcategoryName }}', this)">{{ cat.SubcategoryName }}</button>
            {% endfor %}
        </div>
        {% endif %}

        {% if products %}
            <p class="section-title" id="prodCount">📦 المنتجات المتاحة ({{ products|length }})</p>
            <div class="products-grid" id="productsGrid">
                {% for p in products %}
                <div class="product-card" id="card_{{ p.PrID }}" data-cat="{{ p.SubcategoryName or '' }}">
                    <div style="position:relative;">
                    {% if p.ImageData %}
                        <img src="data:{{ p.ImageMime }};base64,{{ p.ImageData }}" class="product-img" alt="{{ p.PrName }}">
                    {% else %}
                        <div class="product-no-img">📦</div>
                    {% endif %}
                    {% if p.Discount and p.Discount > 0 %}
                    <div style="position:absolute;top:0;right:0;background:#e53935;color:white;font-size:13px;font-weight:bold;padding:6px 14px;border-radius:0 14px 0 14px;letter-spacing:0.5px;box-shadow:0 2px 8px rgba(229,57,53,0.4);">
                        🔥 خصم {{ p.Discount|int }}%
                    </div>
                    {% endif %}
                    </div>
                    <div class="product-info">
                        {% if p.SubcategoryName %}
                            <div class="product-category">{{ p.SubcategoryName }}</div>
                        {% endif %}
                        <div class="product-name">{{ p.PrName }}</div>
                        {% if p.Description %}
                            <div class="product-desc">{{ p.Description[:80] }}{% if p.Description|length > 80 %}...{% endif %}</div>
                        {% else %}
                            <div class="product-desc" style="color:#ccc;">لا يوجد وصف</div>
                        {% endif %}
                        <div class="product-footer">
                            <div>
                                {% if p.Discount and p.Discount > 0 %}
                                    <div style="display:flex;align-items:center;gap:6px;">
                                        <span style="background:#ff6b6b;color:white;font-size:11px;padding:2px 7px;border-radius:10px;font-weight:bold;">-{{ p.Discount|int }}%</span>
                                        <span style="text-decoration:line-through;color:#aaa;font-size:13px;">${{ "%.2f"|format(p.SellPrice or 0) }}</span>
                                    </div>
                                    <div class="product-price" style="color:#ee5a24;">${{ "%.2f"|format((p.SellPrice or 0) * (1 - (p.Discount or 0)/100)) }}</div>
                                {% else %}
                                    <div class="product-price">${{ "%.2f"|format(p.SellPrice or 0) }}</div>
                                {% endif %}
                                <div class="product-stock">المخزون: {{ p.OpeningStock }}</div>
                            </div>
                            <div id="ctrl_{{ p.PrID }}">
                                <button class="add-btn" onclick="addToCart({{ p.PrID }}, '{{ p.PrName|e }}', {{ ((p.SellPrice or 0) * (1-(p.Discount or 0)/100))|round(2) }}, {{ p.OpeningStock }})">
                                    🛒 أضف
                                </button>
                            </div>
                        </div>
                    </div>
                </div>
                {% endfor %}
            </div>
        {% else %}
            <div class="empty-state">
                <div class="icon">🏪</div>
                <h3>لا توجد منتجات متاحة</h3>
                <p>تابعنا قريباً لمنتجات جديدة!</p>
            </div>
        {% endif %}
    </div>

    <!-- Cart Overlay -->
    <div class="overlay" id="overlay" onclick="toggleCart()"></div>

    <!-- Cart Sidebar -->
    <div class="cart-sidebar" id="cartSidebar">
        <div class="cart-header">
            <h2>🛒 سلة المشتريات</h2>
            <button class="cart-close" onclick="toggleCart()">×</button>
        </div>
        <div class="cart-items-list" id="cartItemsDiv">
            <p style="color:#aaa;text-align:center;margin-top:40px;">السلة فارغة</p>
        </div>
        <div class="cart-footer-bar">
            <div class="cart-total">المجموع: $<span id="cartTotal">0.00</span></div>
            <button class="checkout-btn" onclick="goCheckout()">
                <span>💳</span> <span>إتمام الطلب والدفع</span>
            </button>
        </div>
    </div>

    <!-- Product Detail Modal -->
    <div class="prod-modal-overlay" id="prodDetailModal" onclick="closeProdModal(event)">
        <div class="prod-modal-wrapper prod-modal-box" id="prodModalBox">
            <button class="prod-modal-close" onclick="closeProdModalBtn()">×</button>
            <div id="prodModalImgArea"></div>
            <div class="prod-modal-body">
                <div class="prod-modal-cat" id="prodModalCat"></div>
                <div class="prod-modal-name" id="prodModalName"></div>
                <div class="prod-modal-desc" id="prodModalDesc"></div>
                <div class="prod-modal-price-row">
                    <span class="prod-modal-price" id="prodModalPrice"></span>
                    <span class="prod-modal-old" id="prodModalOld" style="display:none"></span>
                    <span class="prod-modal-disc-badge" id="prodModalBadge" style="display:none"></span>
                </div>
                <div class="prod-modal-stock" id="prodModalStock"></div>
                <div class="prod-modal-qty-row">
                    <span class="prod-modal-qty-label">الكمية:</span>
                    <div class="prod-modal-qty-ctrl">
                        <button class="prod-modal-qty-btn" onclick="modalChangeQty(-1)">−</button>
                        <span class="prod-modal-qty-val" id="prodModalQtyVal">1</span>
                        <button class="prod-modal-qty-btn" onclick="modalChangeQty(1)">+</button>
                    </div>
                </div>
                <button class="prod-modal-add-btn" id="prodModalAddBtn" onclick="modalAddToCart()">
                    <span>🛒</span><span id="prodModalBtnText">أضف للسلة</span>
                </button>
            </div>
        </div>
    </div>

    <!-- Login Modal (only shown at checkout) -->
    <div class="modal-overlay" id="loginModal">
        <div class="modal-box modal-relative">
            <button class="modal-close" onclick="closeLoginModal()">&times;</button>
            <div class="modal-header">
                <div class="lock-icon">🔐</div>
                <h2>تسجيل الدخول للمتابعة</h2>
                <p>يرجى تسجيل الدخول لإتمام عملية الشراء</p>
            </div>
            {% with messages = get_flashed_messages(with_categories=true) %}
                {% if messages %}{% for category, message in messages %}
                    <div class="alert alert-{{ category }}">{{ message }}</div>
                {% endfor %}{% endif %}
            {% endwith %}
            <form method="POST" action="{{ url_for('store_login') }}" id="loginForm">
                <input type="hidden" name="cart_data" id="cartDataInput" value="">
                <div class="form-group">
                    <label>اسم المستخدم</label>
                    <input type="text" name="username" placeholder="أدخل اسم المستخدم" required autofocus>
                </div>
                <div class="form-group">
                    <label>كلمة المرور</label>
                    <input type="password" name="password" placeholder="أدخل كلمة المرور" required>
                </div>
                <button type="submit" class="login-submit">تسجيل الدخول والمتابعة →</button>
            </form>
            <p style="text-align:center; margin-top:12px; color:#aaa; font-size:12px;">الافتراضي: admin / admin123</p>
            <div style="display:flex;align-items:center;gap:10px;margin:14px 0 4px;color:#bbb;font-size:13px;">
                <div style="flex:1;height:1px;background:#eee;"></div>
                <span>ليس لديك حساب؟</span>
                <div style="flex:1;height:1px;background:#eee;"></div>
            </div>
            <a href="/register" style="display:block;width:100%;padding:11px;background:white;color:#667eea;border:2px solid #667eea;border-radius:8px;font-size:15px;font-weight:bold;text-align:center;text-decoration:none;transition:background 0.2s;" onmouseover="this.style.background='#f0f2ff'" onmouseout="this.style.background='white'">✨ إنشاء حساب جديد</a>
        </div>
    </div>

    <!-- Bottom Navigation Bar -->
    <nav class="bottom-nav">
        <a href="{{ url_for('store') }}" class="bottom-nav-item active">
            <span class="nav-icon">🏠</span>
            <span>الرئيسية</span>
        </a>
        <a href="#" class="bottom-nav-item" onclick="scrollToProducts(); return false;">
            <span class="nav-icon">📦</span>
            <span>المنتجات</span>
        </a>
        <a href="#" class="bottom-nav-item" onclick="showCategories(); return false;">
            <span class="nav-icon">⊞</span>
            <span>الأقسام</span>
        </a>
        <a href="#" class="bottom-nav-item cart-nav" onclick="toggleCart(); return false;" id="cartNavBtn">
            <span class="nav-icon">🛒</span>
            <span>السلة</span>
            <span class="cart-nav-badge" id="cartNavBadge">0</span>
        </a>
        <a href="#" class="bottom-nav-item" onclick="showAccount(); return false;">
            <span class="nav-icon">👤</span>
            <span>حسابي</span>
        </a>
    </nav>

    <script>
        const isLoggedIn = {{ 'true' if session.get('user_id') else 'false' }};
        const cart = {};

        function addToCart(pid, name, price, maxStock) {
            if (cart[pid]) {
                if (cart[pid].qty < maxStock) cart[pid].qty++;
            } else {
                cart[pid] = { name, price, qty: 1, maxStock };
                document.getElementById('card_' + pid).classList.add('in-cart');
            }
            updateCtrl(pid);
            renderCart();
        }

        function changeQty(pid, delta) {
            if (!cart[pid]) return;
            cart[pid].qty += delta;
            if (cart[pid].qty <= 0) { removeFromCart(pid); return; }
            if (cart[pid].qty > cart[pid].maxStock) cart[pid].qty = cart[pid].maxStock;
            updateCtrl(pid);
            renderCart();
        }

        function removeFromCart(pid) {
            const name = cart[pid] ? cart[pid].name : '';
            const price = cart[pid] ? cart[pid].price : 0;
            const stock = cart[pid] ? cart[pid].maxStock : 0;
            delete cart[pid];
            const card = document.getElementById('card_' + pid);
            if (card) card.classList.remove('in-cart');
            const ctrl = document.getElementById('ctrl_' + pid);
            if (ctrl) ctrl.innerHTML = `<button class="add-btn" onclick="addToCart(${pid}, '${name.replace(/'/g,"\\'")}', ${price}, ${stock})">🛒 أضف</button>`;
            renderCart();
        }

        function updateCtrl(pid) {
            const it = cart[pid];
            if (!it) return;
            const ctrl = document.getElementById('ctrl_' + pid);
            if (!ctrl) return;
            ctrl.innerHTML = `<div class="qty-ctrl">
                <button class="qty-btn" onclick="changeQty(${pid},-1)">−</button>
                <span style="font-weight:bold;min-width:22px;text-align:center;">${it.qty}</span>
                <button class="qty-btn" onclick="changeQty(${pid},1)">+</button>
            </div>`;
        }

        // Product images map (from server)
        const productImages = {
            {% for p in products %}
            {% if p.ImageData %}
            {{ p.PrID }}: { img: "data:{{ p.ImageMime }};base64,{{ p.ImageData }}", name: "{{ p.PrName|e }}" },
            {% endif %}
            {% endfor %}
        };

        function renderCart() {
            const keys = Object.keys(cart);
            const totalQty = keys.reduce((s, k) => s + cart[k].qty, 0);

            // Update badges
            const badge = document.getElementById('cartNavBadge');
            if (totalQty > 0) {
                badge.textContent = totalQty;
                badge.style.display = 'flex';
            } else {
                badge.style.display = 'none';
            }

            const el = document.getElementById('cartItemsDiv');
            if (!keys.length) {
                el.innerHTML = '<p style="color:#aaa;text-align:center;margin-top:40px;">السلة فارغة</p>';
                document.getElementById('cartTotal').textContent = '0.00';
                return;
            }

            let html = '', total = 0;
            keys.forEach(pid => {
                const it = cart[pid];
                const sub = it.price * it.qty;
                total += sub;
                const imgInfo = productImages[pid];
                const thumbHtml = imgInfo
                    ? `<img src="${imgInfo.img}" class="cart-item-thumb" alt="${it.name}">`
                    : `<div class="cart-item-thumb-no">📦</div>`;
                // Make thumb clickable to open detail modal
                const clickableThumb = imgInfo
                    ? `<img src="${imgInfo.img}" class="cart-item-thumb" alt="${it.name}" onclick="openProdModal(${pid})" title="عرض تفاصيل المنتج">`
                    : `<div class="cart-item-thumb-no" onclick="openProdModal(${pid})" title="عرض تفاصيل المنتج">📦</div>`;
                html += `<div class="cart-item">
                    ${clickableThumb}
                    <div class="cart-item-body">
                        <div class="cart-item-name cart-item-name-link" onclick="openProdModal(${pid})">${it.name}</div>
                        <div class="cart-item-price">$${it.price.toFixed(2)} × ${it.qty} = $${sub.toFixed(2)}</div>
                        <div class="qty-ctrl" style="margin-top:5px;">
                            <button class="qty-btn" onclick="changeQty(${pid},-1)">−</button>
                            <span style="font-weight:bold;min-width:22px;text-align:center;">${it.qty}</span>
                            <button class="qty-btn" onclick="changeQty(${pid},1)">+</button>
                        </div>
                    </div>
                    <button class="remove-btn" onclick="removeFromCart(${pid})">×</button>
                </div>`;
            });
            el.innerHTML = html;
            document.getElementById('cartTotal').textContent = total.toFixed(2);
        }

        // ── Product Detail Modal ──────────────────────────────
        let modalPid = null;
        let modalQty = 1;

        // Full product data map (pid -> all fields)
        const productData = {
            {% for p in products %}
            {{ p.PrID }}: {
                name: "{{ p.PrName|e }}",
                cat: "{{ (p.SubcategoryName or '')|e }}",
                desc: "{{ (p.Description or '')|e }}",
                price: {{ (p.SellPrice or 0)|round(2) }},
                discount: {{ p.Discount or 0 }},
                stock: {{ p.OpeningStock }},
                {% if p.ImageData %}
                img: "data:{{ p.ImageMime }};base64,{{ p.ImageData }}",
                {% else %}
                img: null,
                {% endif %}
            },
            {% endfor %}
        };

        function openProdModal(pid) {
            const p = productData[pid];
            if (!p) return;
            modalPid = pid;

            // Set qty to what's already in cart (or 1)
            modalQty = cart[pid] ? cart[pid].qty : 1;
            document.getElementById('prodModalQtyVal').textContent = modalQty;

            // Image
            const imgArea = document.getElementById('prodModalImgArea');
            imgArea.innerHTML = p.img
                ? `<img src="${p.img}" class="prod-modal-img" alt="${p.name}">`
                : `<div class="prod-modal-no-img">📦</div>`;

            // Text fields
            document.getElementById('prodModalCat').textContent = p.cat || '';
            document.getElementById('prodModalName').textContent = p.name;
            document.getElementById('prodModalDesc').textContent = p.desc || 'لا يوجد وصف';
            document.getElementById('prodModalStock').textContent = 'المخزون المتاح: ' + p.stock + ' قطعة';

            // Price
            const priceEl = document.getElementById('prodModalPrice');
            const oldEl = document.getElementById('prodModalOld');
            const badgeEl = document.getElementById('prodModalBadge');
            if (p.discount && p.discount > 0) {
                const discPrice = p.price * (1 - p.discount / 100);
                priceEl.textContent = '$' + discPrice.toFixed(2);
                priceEl.className = 'prod-modal-price discounted';
                oldEl.textContent = '$' + p.price.toFixed(2);
                oldEl.style.display = '';
                badgeEl.textContent = '-' + Math.round(p.discount) + '%';
                badgeEl.style.display = '';
            } else {
                priceEl.textContent = '$' + p.price.toFixed(2);
                priceEl.className = 'prod-modal-price';
                oldEl.style.display = 'none';
                badgeEl.style.display = 'none';
            }

            // Button state
            updateModalBtn();

            // Show modal
            document.getElementById('prodDetailModal').classList.add('active');
            document.body.style.overflow = 'hidden';
        }

        function updateModalBtn() {
            const btn = document.getElementById('prodModalAddBtn');
            const txt = document.getElementById('prodModalBtnText');
            if (cart[modalPid]) {
                btn.className = 'prod-modal-add-btn in-cart';
                txt.textContent = 'تحديث الكمية في السلة';
            } else {
                btn.className = 'prod-modal-add-btn';
                txt.textContent = 'أضف للسلة';
            }
        }

        function modalChangeQty(delta) {
            if (!modalPid) return;
            const p = productData[modalPid];
            modalQty = Math.max(1, Math.min(modalQty + delta, p.stock));
            document.getElementById('prodModalQtyVal').textContent = modalQty;
        }

        function modalAddToCart() {
            if (!modalPid) return;
            const p = productData[modalPid];
            const finalPrice = p.discount > 0 ? +(p.price * (1 - p.discount / 100)).toFixed(2) : p.price;

            if (cart[modalPid]) {
                cart[modalPid].qty = modalQty;
            } else {
                cart[modalPid] = { name: p.name, price: finalPrice, qty: modalQty, maxStock: p.stock };
                const card = document.getElementById('card_' + modalPid);
                if (card) card.classList.add('in-cart');
            }
            updateCtrl(modalPid);
            renderCart();
            updateModalBtn();

            // Flash confirmation
            const btn = document.getElementById('prodModalAddBtn');
            const originalBg = btn.style.background;
            btn.style.background = 'linear-gradient(135deg,#28a745,#20c997)';
            document.getElementById('prodModalBtnText').textContent = '✅ تمت الإضافة!';
            setTimeout(() => {
                updateModalBtn();
            }, 1200);
        }

        function closeProdModal(e) {
            if (e.target === document.getElementById('prodDetailModal')) {
                closeProdModalBtn();
            }
        }

        function closeProdModalBtn() {
            document.getElementById('prodDetailModal').classList.remove('active');
            document.body.style.overflow = '';
            modalPid = null;
        }
        // ─────────────────────────────────────────────────────

        function toggleCart() {
            document.getElementById('cartSidebar').classList.toggle('open');
            document.getElementById('overlay').classList.toggle('active');
        }
function goCheckout() {
    // التحقق من أن السلة ليست فارغة
    if (!Object.keys(cart).length) {
        alert('السلة فارغة! أضف منتجات أولاً.');
        return;
    }

    // تحويل بيانات السلة إلى JSON
    const cartData = JSON.stringify(cart);

    // إرسال المستخدم مباشرة إلى صفحة الدفع بدون طلب تسجيل الدخول
    const form = document.createElement('form');
    form.method = 'POST';
    form.action = '/store_checkout';

    const inp = document.createElement('input');
    inp.type = 'hidden';
    inp.name = 'cart_data';
    inp.value = cartData;

    form.appendChild(inp);
    document.body.appendChild(form);
    form.submit();
}
        function closeCart() {
            document.getElementById('cartSidebar').classList.remove('open');
            document.getElementById('overlay').classList.remove('active');
        }

        function closeLoginModal() {
            document.getElementById('loginModal').classList.remove('active');
            document.body.style.overflow = '';
        }

        function scrollToProducts() {
            const el = document.getElementById('productsGrid') || document.getElementById('prodCount');
            if (el) el.scrollIntoView({ behavior: 'smooth' });
        }

        function showCategories() {
            const filter = document.querySelector('.category-filter');
            if (filter) filter.scrollIntoView({ behavior: 'smooth' });
        }

        function showAccount() {
            {% if session.get('user_id') %}
                alert('أنت مسجل الدخول كـ {{ session.username }}');
            {% else %}
                document.getElementById('cartDataInput').value = JSON.stringify(cart);
                document.getElementById('loginModal').classList.add('active');
                document.body.style.overflow = 'hidden';
            {% endif %}
        }

        function filterCat(cat, btn) {
            document.querySelectorAll('.cat-btn').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            const cards = document.querySelectorAll('.product-card');
            let visible = 0;
            cards.forEach(card => {
                if (cat === 'all' || card.dataset.cat === cat) {
                    card.style.display = '';
                    visible++;
                } else {
                    card.style.display = 'none';
                }
            });
            const title = document.getElementById('prodCount');
            if (title) title.textContent = `📦 المنتجات المتاحة (${visible})`;
        }

        document.getElementById('loginModal').addEventListener('click', function(e) {
            if (e.target === this) closeLoginModal();
        });
    </script>
</body>
</html>'''
    categories = get_db().execute('SELECT DISTINCT SubcategoryName FROM Subcategory ORDER BY SubcategoryName').fetchall()
    return render_template_string(template, products=products, session=session, discounts=discounts, categories=categories)


@app.route('/store_login', methods=['POST'])
def store_login():
    username = request.form['username']
    password = request.form['password']
    cart_data = request.form.get('cart_data', '{}')

    db = get_db()
    user = db.execute('SELECT * FROM User WHERE UserName = ?', (username,)).fetchone()

    if user and check_password_hash(user['UserPassword'], password):
        session['user_id'] = user['UserID']
        session['username'] = user['UserName']
        session['user_position'] = user['UserPosition']

        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        db.execute('INSERT INTO LoginHistory (UserID, UserName, LoginTime) VALUES (?, ?, ?)',
                   (user['UserID'], user['UserName'], now))
        db.commit()
        hist = db.execute('SELECT last_insert_rowid() as id').fetchone()
        session['history_id'] = hist['id']
        db.close()

        flash('مرحباً بك، ' + user['UserName'] + '!', 'success')
        # If cart has items, go to checkout regardless of role
        try:
            import json
            cart = json.loads(cart_data)
            if cart:
                from flask import make_response
                resp = make_response(render_template_string('''
                    <form id="f" method="POST" action="/store_checkout">
                        <input name="cart_data" value="{{ cd }}">
                    </form>
                    <script>document.getElementById("f").submit();</script>
                ''', cd=cart_data))
                return resp
        except:
            pass
        if user['UserPosition'] == 'Admin':
            return redirect(url_for('dashboard'))
        return redirect(url_for('store'))
    else:
        db.close()
        flash('اسم المستخدم أو كلمة المرور غير صحيحة.', 'danger')
        return redirect(url_for('store'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        db = get_db()
        user = db.execute('SELECT * FROM User WHERE UserName = ?', (username,)).fetchone()

        if user and check_password_hash(user['UserPassword'], password):
            session['user_id'] = user['UserID']
            session['username'] = user['UserName']
            session['user_position'] = user['UserPosition']

            # Req #2: record login time
            now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            db.execute('INSERT INTO LoginHistory (UserID, UserName, LoginTime) VALUES (?, ?, ?)',
                       (user['UserID'], user['UserName'], now))
            db.commit()
            # Store history id in session to update logout later
            hist = db.execute('SELECT last_insert_rowid() as id').fetchone()
            session['history_id'] = hist['id']
            db.close()

            flash('Login successful!', 'success')
            if user['UserPosition'] == 'User':
                return redirect(url_for('user_shop'))
            return redirect(url_for('dashboard'))
        else:
            db.close()
            flash('Invalid username or password', 'danger')

    return render_template_string(LOGIN_TEMPLATE)


@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('store'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')

        if not username or len(username) < 3:
            flash('اسم المستخدم يجب أن يكون 3 أحرف على الأقل.', 'danger')
            return render_template_string(REGISTER_TEMPLATE)
        if len(password) < 6:
            flash('كلمة المرور يجب أن تكون 6 أحرف على الأقل.', 'danger')
            return render_template_string(REGISTER_TEMPLATE)
        if password != confirm:
            flash('كلمتا المرور غير متطابقتين.', 'danger')
            return render_template_string(REGISTER_TEMPLATE)

        db = get_db()
        existing = db.execute('SELECT * FROM User WHERE UserName = ?', (username,)).fetchone()
        if existing:
            db.close()
            flash('اسم المستخدم مستخدم بالفعل، اختر اسماً آخر.', 'danger')
            return render_template_string(REGISTER_TEMPLATE)

        hashed = generate_password_hash(password)
        db.execute('INSERT INTO User (UserName, UserPassword, UserPosition) VALUES (?, ?, ?)',
                   (username, hashed, 'User'))
        db.commit()
        # Auto-login after registration
        new_user = db.execute('SELECT * FROM User WHERE UserName = ?', (username,)).fetchone()
        # Record login history
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        db.execute('INSERT INTO LoginHistory (UserID, UserName, LoginTime) VALUES (?, ?, ?)',
                   (new_user['UserID'], username, now))
        db.commit()
        hist = db.execute('SELECT last_insert_rowid() as id').fetchone()
        db.close()
        session['user_id'] = new_user['UserID']
        session['username'] = username
        session['user_position'] = 'User'
        session['history_id'] = hist['id']
        flash('مرحباً! تم إنشاء حسابك بنجاح 🎉', 'success')
        return redirect(url_for('store'))

    return render_template_string(REGISTER_TEMPLATE)


@app.route('/logout')
def logout():
    # Req #2: record logout time
    if 'history_id' in session:
        try:
            db = get_db()
            now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            db.execute('UPDATE LoginHistory SET LogoutTime = ? WHERE HistoryID = ?',
                       (now, session['history_id']))
            db.commit()
            db.close()
        except:
            pass

    session.clear()
    flash('Logged out successfully', 'success')
    return redirect(url_for('store'))


@app.route('/dashboard')
@login_required
def dashboard():
    # User role has no dashboard — redirect to their shop
    if session.get('user_position') == 'User':
        return redirect(url_for('user_shop'))
    db = get_db()
    stats = {
        'products': db.execute('SELECT COUNT(*) as count FROM Products').fetchone()['count'],
        'customers': db.execute('SELECT COUNT(*) as count FROM Customer').fetchone()['count'],
        'invoices': db.execute('SELECT COUNT(*) as count FROM Invoice').fetchone()['count'],
        'revenue': db.execute('SELECT COALESCE(SUM(GrandTotal), 0) as total FROM Invoice').fetchone()['total']
    }
    low_stock = db.execute(
        'SELECT PrName, OpeningStock FROM Products WHERE OpeningStock <= 5 ORDER BY OpeningStock ASC'
    ).fetchall()
    db.close()
    return render_template_string(DASHBOARD_TEMPLATE, stats=stats, session=session, low_stock=low_stock)


# ── Req #2: Login History page (Admin only) ────────────────────────────────────
@app.route('/login_history')
@admin_required
def login_history():
    db = get_db()
    history = db.execute(
        'SELECT * FROM LoginHistory ORDER BY HistoryID DESC LIMIT 200'
    ).fetchall()
    db.close()

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>Login History</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #f4f4f4; }
        .navbar { background: #333; color: white; padding: 15px 30px; display: flex; justify-content: space-between; align-items: center; }
        .navbar a { color: white; text-decoration: none; margin-left: 20px; }
        .container { padding: 30px; max-width: 1000px; margin: 0 auto; }
        table { width: 100%; background: white; border-radius: 10px; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,0.1); border-collapse: collapse; }
        th { background: #667eea; color: white; padding: 12px 15px; text-align: left; }
        td { padding: 10px 15px; border-bottom: 1px solid #eee; font-size: 14px; }
        tr:hover { background: #f8f9fa; }
        .badge-in { background: #d4edda; color: #155724; padding: 3px 8px; border-radius: 4px; font-size: 12px; }
        .badge-active { background: #fff3cd; color: #856404; padding: 3px 8px; border-radius: 4px; font-size: 12px; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>📋 Login History</h1>
        <div>
            <a href="{{ url_for('dashboard') }}">Dashboard</a>
            <a href="{{ url_for('logout') }}">Logout</a>
        </div>
    </div>
    <div class="container">
        <h2 style="margin-bottom:20px;">User Login / Logout Audit Log</h2>
        <table>
            <tr>
                <th>#</th>
                <th>Username</th>
                <th>Login Time</th>
                <th>Logout Time</th>
                <th>Status</th>
            </tr>
            {% for h in history %}
            <tr>
                <td>{{ h.HistoryID }}</td>
                <td>{{ h.UserName }}</td>
                <td>{{ h.LoginTime }}</td>
                <td>{{ h.LogoutTime or '—' }}</td>
                <td>
                    {% if h.LogoutTime %}
                        <span class="badge-in">Logged Out</span>
                    {% else %}
                        <span class="badge-active">Active / Session</span>
                    {% endif %}
                </td>
            </tr>
            {% endfor %}
        </table>
    </div>
</body>
</html>'''
    return render_template_string(template, history=history)


# ── Products ──────────────────────────────────────────────────────────────────

@app.route('/products')
@login_required
def products():
    db = get_db()
    products = db.execute('''
        SELECT p.*, s.SubcategoryName
        FROM Products p
        LEFT JOIN Subcategory s ON p.SupCategoryID = s.SubcategoryID
        ORDER BY p.PrID DESC
    ''').fetchall()
    subcategories = db.execute('SELECT * FROM Subcategory').fetchall()
    db.close()

    # Convert image blob to base64 for display
    products_list = []
    for p in products:
        d = dict(p)
        if d.get('ImageData'):
            d['ImageData'] = base64.b64encode(d['ImageData']).decode('utf-8')
        products_list.append(d)

    return render_template_string(PRODUCTS_TEMPLATE, products=products_list, subcategories=subcategories)


@app.route('/add_product', methods=['POST'])
@login_required
def add_product():
    image_data = None
    image_mime = None
    if 'image' in request.files:
        img = request.files['image']
        if img and img.filename:
            image_data = img.read()
            image_mime = img.mimetype

    db = get_db()
    db.execute('''INSERT INTO Products (PrName, SupCategoryID, Description, CostPrice, SellPrice, OpeningStock, ImageData, ImageMime)
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
               (request.form['name'],
                request.form.get('subcategory_id') or None,
                request.form.get('description'),
                request.form['cost_price'],
                request.form['sell_price'],
                request.form.get('stock', 0),
                image_data,
                image_mime))
    db.commit()
    db.close()
    flash('Product added successfully!', 'success')
    return redirect(url_for('products'))


@app.route('/delete_product/<int:id>')
@login_required
def delete_product(id):
    db = get_db()
    db.execute('DELETE FROM Products WHERE PrID = ?', (id,))
    db.commit()
    db.close()
    flash('Product deleted successfully!', 'success')
    return redirect(url_for('products'))


# ── Customers ────────────────────────────────────────────────────────────────

@app.route('/customers')
@login_required
def customers():
    db = get_db()
    customers = db.execute('SELECT * FROM Customer ORDER BY CustID DESC').fetchall()
    db.close()

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>Customers</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #f4f4f4; }
        .navbar { background: #333; color: white; padding: 15px 30px; display: flex; justify-content: space-between; align-items: center; }
        .navbar a { color: white; text-decoration: none; margin-left: 20px; }
        .container { padding: 30px; max-width: 1200px; margin: 0 auto; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
        .btn { padding: 10px 20px; background: #667eea; color: white; border: none; border-radius: 5px; cursor: pointer; text-decoration: none; display: inline-block; }
        .btn:hover { background: #5568d3; }
        .btn-danger { background: #dc3545; padding: 6px 12px; font-size: 13px; }
        .btn-danger:hover { background: #c82333; }
        table { width: 100%; background: white; border-radius: 10px; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,0.1); border-collapse: collapse; }
        th { background: #667eea; color: white; padding: 12px 15px; text-align: left; }
        td { padding: 10px 15px; border-bottom: 1px solid #eee; }
        tr:hover { background: #f8f9fa; }
        .modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.5); z-index: 1000; }
        .modal-content { background: white; margin: 80px auto; padding: 30px; width: 90%; max-width: 500px; border-radius: 10px; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; font-weight: bold; }
        input { width: 100%; padding: 9px; border: 1px solid #ddd; border-radius: 5px; }
        .close { float: right; font-size: 28px; cursor: pointer; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>👥 Customers</h1>
        <div>
            <a href="{{ url_for('dashboard') }}">Dashboard</a>
            <a href="{{ url_for('logout') }}">Logout</a>
        </div>
    </div>
    <div class="container">
        <div class="header">
            <h2>Customer Management</h2>
            <button class="btn" onclick="document.getElementById('addModal').style.display='block'">+ Add Customer</button>
        </div>
        <table>
            <tr>
                <th>ID</th><th>Name</th><th>Contact</th><th>City</th><th>Register Date</th><th>Actions</th>
            </tr>
            {% for c in customers %}
            <tr>
                <td>{{ c.CustID }}</td>
                <td>{{ c.Custname }}</td>
                <td>{{ c.ContactNo or '—' }}</td>
                <td>{{ c.City or '—' }}</td>
                <td>{{ c.RegisterDate }}</td>
                <td><a href="{{ url_for('delete_customer', id=c.CustID) }}" class="btn btn-danger" onclick="return confirm('Delete?')">Delete</a></td>
            </tr>
            {% endfor %}
        </table>
    </div>
    <div id="addModal" class="modal">
        <div class="modal-content">
            <span class="close" onclick="document.getElementById('addModal').style.display='none'">&times;</span>
            <h2 style="margin-bottom:20px;">Add Customer</h2>
            <form method="POST" action="{{ url_for('add_customer') }}">
                <div class="form-group"><label>Customer Name</label><input type="text" name="name" required></div>
                <div class="form-group"><label>Contact Number</label><input type="text" name="contact"></div>
                <div class="form-group"><label>City</label><input type="text" name="city"></div>
                <button type="submit" class="btn" style="width:100%;">Add Customer</button>
            </form>
        </div>
    </div>
</body>
</html>'''
    return render_template_string(template, customers=customers)


@app.route('/add_customer', methods=['POST'])
@login_required
def add_customer():
    db = get_db()
    db.execute('INSERT INTO Customer (Custname, ContactNo, City) VALUES (?, ?, ?)',
               (request.form['name'], request.form['contact'], request.form['city']))
    db.commit()
    db.close()
    flash('Customer added successfully!', 'success')
    return redirect(url_for('customers'))


@app.route('/delete_customer/<int:id>')
@login_required
def delete_customer(id):
    db = get_db()
    db.execute('DELETE FROM Customer WHERE CustID = ?', (id,))
    db.commit()
    db.close()
    flash('Customer deleted successfully!', 'success')
    return redirect(url_for('customers'))


# ── Req #5: Shop page — customer buys products → invoice created automatically ─
# ── Req #4: Delivery method is chosen here (not in product form) ──────────────

@app.route('/shop', methods=['GET', 'POST'])
@login_required
def shop():
    # User-role should use the simplified user shop
    if session.get('user_position') == 'User':
        return redirect(url_for('user_shop'))
    if request.method == 'POST':
        customer_id = request.form.get('customer_id')
        salesman_id = request.form.get('salesman_id') or None
        payment_type = request.form.get('payment_type')
        delivery_method = request.form.get('delivery_method')   # Req #4
        product_ids = request.form.getlist('product_id[]')
        quantities = request.form.getlist('quantity[]')

        if not customer_id or not product_ids:
            flash('Please select a customer and at least one product.', 'danger')
            return redirect(url_for('shop'))

        db = get_db()
        grand_total = 0.0
        items = []

        for pid, qty in zip(product_ids, quantities):
            if not pid or not qty or int(qty) <= 0:
                continue
            product = db.execute('SELECT * FROM Products WHERE PrID = ?', (pid,)).fetchone()
            if product:
                unit_price = product['SellPrice'] or 0
                grand_total += unit_price * int(qty)
                items.append({'pid': pid, 'unit_price': unit_price, 'qty': int(qty)})

        if not items:
            flash('No valid products selected.', 'danger')
            db.close()
            return redirect(url_for('shop'))

        # Create invoice automatically (Req #5)
        now = datetime.now().strftime('%Y-%m-%d')
        c = db.cursor()
        c.execute('''INSERT INTO Invoice (InvDate, CustomerID, SalesmanID, GrandTotal, PaymentType, DeliveryMethod)
                     VALUES (?, ?, ?, ?, ?, ?)''',
                  (now, customer_id, salesman_id, grand_total, payment_type, delivery_method))
        invoice_id = c.lastrowid

        for item in items:
            c.execute('''INSERT INTO Invoice_Items (InvID, PrID, UnitPrice, Quantity)
                         VALUES (?, ?, ?, ?)''',
                      (invoice_id, item['pid'], item['unit_price'], item['qty']))
            # Update stock
            c.execute('UPDATE Products SET OpeningStock = OpeningStock - ? WHERE PrID = ?',
                      (item['qty'], item['pid']))

        db.commit()
        db.close()
        flash(f'Sale completed! Invoice #INV-{invoice_id} created. Total: ${grand_total:.2f}', 'success')
        return redirect(url_for('invoice_detail', inv_id=invoice_id))

    # GET — show shop
    db = get_db()
    customers = db.execute('SELECT * FROM Customer ORDER BY Custname').fetchall()
    salesmen = db.execute('SELECT * FROM SalesMan').fetchall()
    products_raw = db.execute('''
        SELECT p.*, s.SubcategoryName FROM Products p
        LEFT JOIN Subcategory s ON p.SupCategoryID = s.SubcategoryID
        WHERE p.OpeningStock > 0
        ORDER BY p.PrName
    ''').fetchall()
    db.close()

    # base64 images
    products = []
    for p in products_raw:
        d = dict(p)
        if d.get('ImageData'):
            d['ImageData'] = base64.b64encode(d['ImageData']).decode('utf-8')
        products.append(d)

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>Shop - New Sale</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #f4f4f4; }
        .navbar { background: #333; color: white; padding: 15px 30px; display: flex; justify-content: space-between; }
        .navbar a { color: white; text-decoration: none; margin-left: 20px; }
        .container { padding: 30px; max-width: 1100px; margin: 0 auto; }
        .layout { display: grid; grid-template-columns: 1fr 340px; gap: 24px; }
        .card { background: white; border-radius: 10px; padding: 24px; box-shadow: 0 2px 10px rgba(0,0,0,0.08); }
        .card h3 { margin-bottom: 18px; color: #444; font-size: 16px; border-bottom: 2px solid #667eea; padding-bottom: 8px; }
        .form-group { margin-bottom: 14px; }
        label { display: block; margin-bottom: 5px; font-weight: bold; font-size: 13px; color: #555; }
        select, input { width: 100%; padding: 9px; border: 1px solid #ddd; border-radius: 5px; font-size: 14px; }
        .btn { padding: 12px 20px; background: #667eea; color: white; border: none; border-radius: 6px; cursor: pointer; font-size: 15px; width: 100%; font-weight: bold; }
        .btn:hover { background: #5568d3; }
        .product-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(160px, 1fr)); gap: 14px; }
        .product-item { border: 2px solid #eee; border-radius: 8px; padding: 12px; cursor: pointer; transition: border-color 0.2s; background: white; }
        .product-item.selected { border-color: #667eea; background: #f0f2ff; }
        .product-item img { width: 100%; height: 100px; object-fit: cover; border-radius: 6px; margin-bottom: 8px; }
        .product-item .no-img { width: 100%; height: 100px; background: #f0f0f0; border-radius: 6px; display: flex; align-items: center; justify-content: center; font-size: 36px; margin-bottom: 8px; }
        .product-item h4 { font-size: 13px; margin-bottom: 4px; }
        .product-item .price { color: #667eea; font-weight: bold; font-size: 14px; }
        .product-item .stock { color: #888; font-size: 12px; }
        .qty-row { margin-top: 8px; display: none; }
        .qty-row input { padding: 5px; font-size: 13px; }
        .cart-item { display: flex; justify-content: space-between; align-items: center; padding: 8px 0; border-bottom: 1px solid #eee; font-size: 14px; }
        .cart-total { font-size: 18px; font-weight: bold; color: #333; margin-top: 12px; }
        .alert { padding: 12px; margin-bottom: 15px; border-radius: 5px; }
        .alert-danger { background: #f8d7da; color: #721c24; }
        .alert-success { background: #d4edda; color: #155724; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>🛒 New Sale</h1>
        <div>
            <a href="{{ url_for('dashboard') }}">Dashboard</a>
            <a href="{{ url_for('logout') }}">Logout</a>
        </div>
    </div>
    <div class="container">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}{% for category, message in messages %}
                <div class="alert alert-{{ category }}">{{ message }}</div>
            {% endfor %}{% endif %}
        {% endwith %}

        <form method="POST" id="shopForm">
        <div class="layout">
            <!-- Products grid -->
            <div>
                <div class="card">
                    <h3>📦 Select Products</h3>
                    <div class="product-grid" id="productGrid">
                        {% for p in products %}
                        <div class="product-item" id="pi_{{ p.PrID }}" onclick="toggleProduct({{ p.PrID }}, '{{ p.PrName }}', {{ p.SellPrice or 0 }})">
                            {% if p.ImageData %}
                                <img src="data:{{ p.ImageMime }};base64,{{ p.ImageData }}">
                            {% else %}
                                <div class="no-img">📦</div>
                            {% endif %}
                            <h4>{{ p.PrName }}</h4>
                            {% if p.SubcategoryName %}<div style="font-size:11px;color:#888;">{{ p.SubcategoryName }}</div>{% endif %}
                            <div class="price">${{ "%.2f"|format(p.SellPrice or 0) }}</div>
                            <div class="stock">Stock: {{ p.OpeningStock }}</div>
                            <div class="qty-row" id="qty_{{ p.PrID }}">
                                <input type="number" id="qtyVal_{{ p.PrID }}" min="1" max="{{ p.OpeningStock }}" value="1"
                                    onclick="event.stopPropagation()"
                                    onchange="updateCart({{ p.PrID }}, '{{ p.PrName }}', {{ p.SellPrice or 0 }})">
                            </div>
                            <input type="hidden" name="product_id[]" id="hiddenPid_{{ p.PrID }}" disabled value="{{ p.PrID }}">
                            <input type="hidden" name="quantity[]" id="hiddenQty_{{ p.PrID }}" disabled value="1">
                        </div>
                        {% endfor %}
                    </div>
                </div>
            </div>

            <!-- Order summary & customer info -->
            <div>
                <div class="card" style="margin-bottom:16px;">
                    <h3>👤 Customer & Sale Info</h3>
                    <div class="form-group">
                        <label>Customer *</label>
                        <select name="customer_id" required>
                            <option value="">-- Select --</option>
                            {% for c in customers %}
                            <option value="{{ c.CustID }}">{{ c.Custname }}</option>
                            {% endfor %}
                        </select>
                    </div>
                    <div class="form-group">
                        <label>Salesman (optional)</label>
                        <select name="salesman_id">
                            <option value="">-- None --</option>
                            {% for s in salesmen %}
                            <option value="{{ s.SIDNum }}">{{ s.SalesmanID }}</option>
                            {% endfor %}
                        </select>
                    </div>
                    <div class="form-group">
                        <label>Payment Type *</label>
                        <select name="payment_type" required>
                            <option value="Cash">Cash</option>
                            <option value="Credit Card">Credit Card</option>
                            <option value="Bank Transfer">Bank Transfer</option>
                        </select>
                    </div>
                    <!-- Req #4: Delivery method in the sale/purchase flow -->
                    <div class="form-group">
                        <label>Delivery Method *</label>
                        <select name="delivery_method" required>
                            <option value="Pickup">Pickup (In-Store)</option>
                            <option value="Home Delivery">Home Delivery</option>
                            <option value="Express">Express Delivery</option>
                            <option value="Shipping">Shipping / Courier</option>
                        </select>
                    </div>
                </div>

                <div class="card">
                    <h3>🧾 Cart</h3>
                    <div id="cartItems">
                        <p style="color:#aaa;font-size:13px;">No products selected yet.</p>
                    </div>
                    <div class="cart-total">Total: $<span id="cartTotal">0.00</span></div>
                    <br>
                    <button type="submit" class="btn">✅ Complete Sale & Generate Invoice</button>
                </div>
            </div>
        </div>
        </form>
    </div>

    <script>
        const cart = {};

        function toggleProduct(pid, name, price) {
            const item = document.getElementById('pi_' + pid);
            const qtyDiv = document.getElementById('qty_' + pid);
            const hiddenPid = document.getElementById('hiddenPid_' + pid);
            const hiddenQty = document.getElementById('hiddenQty_' + pid);

            if (cart[pid]) {
                delete cart[pid];
                item.classList.remove('selected');
                qtyDiv.style.display = 'none';
                hiddenPid.disabled = true;
                hiddenQty.disabled = true;
            } else {
                cart[pid] = { name, price, qty: 1 };
                item.classList.add('selected');
                qtyDiv.style.display = 'block';
                hiddenPid.disabled = false;
                hiddenQty.disabled = false;
            }
            renderCart();
        }

        function updateCart(pid, name, price) {
            const qty = parseInt(document.getElementById('qtyVal_' + pid).value) || 1;
            document.getElementById('hiddenQty_' + pid).value = qty;
            if (cart[pid]) { cart[pid].qty = qty; }
            renderCart();
        }

        function renderCart() {
            const el = document.getElementById('cartItems');
            const keys = Object.keys(cart);
            if (!keys.length) {
                el.innerHTML = '<p style="color:#aaa;font-size:13px;">No products selected yet.</p>';
                document.getElementById('cartTotal').textContent = '0.00';
                return;
            }
            let html = '';
            let total = 0;
            keys.forEach(pid => {
                const it = cart[pid];
                const sub = it.price * it.qty;
                total += sub;
                html += `<div class="cart-item"><span>${it.name} x${it.qty}</span><span>$${sub.toFixed(2)}</span></div>`;
            });
            el.innerHTML = html;
            document.getElementById('cartTotal').textContent = total.toFixed(2);
        }
    </script>
</body>
</html>'''
    return render_template_string(template, customers=customers, salesmen=salesmen, products=products)


# ── Invoices ─────────────────────────────────────────────────────────────────

@app.route('/invoices')
@admin_required
def invoices():
    db = get_db()
    invoices = db.execute('''SELECT i.*, c.Custname, s.SalesmanID
                             FROM Invoice i
                             LEFT JOIN Customer c ON i.CustomerID = c.CustID
                             LEFT JOIN SalesMan s ON i.SalesmanID = s.SIDNum
                             ORDER BY i.InvID DESC''').fetchall()
    db.close()

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>Invoices</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #f4f4f4; }
        .navbar { background: #333; color: white; padding: 15px 30px; display: flex; justify-content: space-between; align-items: center; }
        .navbar a { color: white; text-decoration: none; margin-left: 20px; }
        .container { padding: 30px; max-width: 1200px; margin: 0 auto; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
        .btn { padding: 10px 20px; background: #667eea; color: white; border: none; border-radius: 5px; cursor: pointer; text-decoration: none; display: inline-block; }
        .btn-sm { padding: 5px 12px; font-size: 13px; }
        table { width: 100%; background: white; border-radius: 10px; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,0.1); border-collapse: collapse; }
        th { background: #667eea; color: white; padding: 12px 15px; text-align: left; font-size: 14px; }
        td { padding: 10px 15px; border-bottom: 1px solid #eee; font-size: 14px; }
        tr:hover { background: #f8f9fa; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>🧾 Invoices</h1>
        <div>
            <a href="{{ url_for('dashboard') }}">Dashboard</a>
            <a href="{{ url_for('shop') }}">+ New Sale</a>
            <a href="{{ url_for('logout') }}">Logout</a>
        </div>
    </div>
    <div class="container">
        <div class="header">
            <h2>All Invoices</h2>
            <a href="{{ url_for('shop') }}" class="btn">+ New Sale</a>
        </div>
        <table>
            <tr>
                <th>Invoice #</th><th>Date</th><th>Customer</th><th>Salesman</th>
                <th>Total</th><th>Payment</th><th>Delivery</th><th>Details</th>
            </tr>
            {% for inv in invoices %}
            <tr>
                <td>INV-{{ inv.InvID }}</td>
                <td>{{ inv.InvDate }}</td>
                <td>{{ inv.Custname or 'N/A' }}</td>
                <td>{{ inv.SalesmanID or '—' }}</td>
                <td>${{ "%.2f"|format(inv.GrandTotal or 0) }}</td>
                <td>{{ inv.PaymentType }}</td>
                <td>{{ inv.DeliveryMethod or '—' }}</td>
                <td><a href="{{ url_for('invoice_detail', inv_id=inv.InvID) }}" class="btn btn-sm">View</a></td>
            </tr>
            {% endfor %}
        </table>
    </div>
</body>
</html>'''
    return render_template_string(template, invoices=invoices)


@app.route('/invoice/<int:inv_id>')
@login_required
def invoice_detail(inv_id):
    db = get_db()
    inv = db.execute('''SELECT i.*, c.Custname, c.ContactNo, c.City, s.SalesmanID
                        FROM Invoice i
                        LEFT JOIN Customer c ON i.CustomerID = c.CustID
                        LEFT JOIN SalesMan s ON i.SalesmanID = s.SIDNum
                        WHERE i.InvID = ?''', (inv_id,)).fetchone()
    items = db.execute('''SELECT ii.*, p.PrName FROM Invoice_Items ii
                          JOIN Products p ON ii.PrID = p.PrID
                          WHERE ii.InvID = ?''', (inv_id,)).fetchall()
    db.close()

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>Invoice INV-{{ inv.InvID }}</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #f4f4f4; }
        .navbar { background: #333; color: white; padding: 15px 30px; display: flex; justify-content: space-between; }
        .navbar a { color: white; text-decoration: none; margin-left: 20px; }
        .container { padding: 30px; max-width: 800px; margin: 0 auto; }
        .invoice-card { background: white; border-radius: 10px; padding: 40px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .inv-header { display: flex; justify-content: space-between; margin-bottom: 30px; border-bottom: 2px solid #667eea; padding-bottom: 20px; }
        .inv-header h2 { color: #667eea; font-size: 28px; }
        .inv-meta { font-size: 14px; color: #555; line-height: 1.8; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th { background: #667eea; color: white; padding: 10px 12px; text-align: left; font-size: 14px; }
        td { padding: 9px 12px; border-bottom: 1px solid #eee; font-size: 14px; }
        .total-row td { font-weight: bold; font-size: 16px; border-top: 2px solid #333; }
        .btn { padding: 10px 20px; background: #667eea; color: white; border: none; border-radius: 5px; cursor: pointer; text-decoration: none; display: inline-block; margin-right: 10px; }
        @media print { .navbar, .no-print { display: none; } body { background: white; } }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>🧾 Invoice Detail</h1>
        <div>
            <a href="{{ url_for('invoices') }}">Back</a>
            <a href="{{ url_for('dashboard') }}">Dashboard</a>
        </div>
    </div>
    <div class="container">
        <div class="invoice-card">
            <div class="inv-header">
                <div>
                    <h2>INVOICE</h2>
                    <p style="color:#888;">#INV-{{ inv.InvID }}</p>
                </div>
                <div class="inv-meta" style="text-align:right;">
                    <strong>Date:</strong> {{ inv.InvDate }}<br>
                    <strong>Payment:</strong> {{ inv.PaymentType }}<br>
                    <strong>Delivery:</strong> {{ inv.DeliveryMethod or '—' }}
                </div>
            </div>

            <div style="display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-bottom:24px;">
                <div class="inv-meta">
                    <strong>Customer:</strong> {{ inv.Custname or 'N/A' }}<br>
                    <strong>Phone:</strong> {{ inv.ContactNo or '—' }}<br>
                    <strong>City:</strong> {{ inv.City or '—' }}
                </div>
                <div class="inv-meta">
                    <strong>Salesman:</strong> {{ inv.SalesmanID or '—' }}
                </div>
            </div>

            <table>
                <tr><th>Product</th><th>Unit Price</th><th>Qty</th><th>Subtotal</th></tr>
                {% for item in items %}
                <tr>
                    <td>{{ item.PrName }}</td>
                    <td>${{ "%.2f"|format(item.UnitPrice or 0) }}</td>
                    <td>{{ item.Quantity }}</td>
                    <td>${{ "%.2f"|format((item.UnitPrice or 0) * (item.Quantity or 0)) }}</td>
                </tr>
                {% endfor %}
                <tr class="total-row">
                    <td colspan="3">Grand Total</td>
                    <td>${{ "%.2f"|format(inv.GrandTotal or 0) }}</td>
                </tr>
            </table>

            <div class="no-print" style="margin-top:20px;">
                <button onclick="window.print()" class="btn">🖨 Print Invoice</button>
                <a href="{{ url_for('invoices') }}" class="btn" style="background:#6c757d;">Back to Invoices</a>
            </div>
        </div>
    </div>
</body>
</html>'''
    return render_template_string(template, inv=inv, items=items)


# ── Salesmen ──────────────────────────────────────────────────────────────────

@app.route('/salesmen')
@admin_required
def salesmen():
    db = get_db()
    salesmen = db.execute('SELECT * FROM SalesMan ORDER BY SIDNum DESC').fetchall()
    db.close()

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>Salesmen</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #f4f4f4; }
        .navbar { background: #333; color: white; padding: 15px 30px; display: flex; justify-content: space-between; align-items: center; }
        .navbar a { color: white; text-decoration: none; margin-left: 20px; }
        .container { padding: 30px; max-width: 1200px; margin: 0 auto; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
        .btn { padding: 10px 20px; background: #667eea; color: white; border: none; border-radius: 5px; cursor: pointer; text-decoration: none; display: inline-block; }
        .btn-danger { background: #dc3545; padding: 6px 12px; font-size: 13px; }
        table { width: 100%; background: white; border-radius: 10px; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,0.1); border-collapse: collapse; }
        th { background: #667eea; color: white; padding: 12px 15px; text-align: left; }
        td { padding: 10px 15px; border-bottom: 1px solid #eee; }
        tr:hover { background: #f8f9fa; }
        .modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.5); z-index: 1000; }
        .modal-content { background: white; margin: 80px auto; padding: 30px; width: 90%; max-width: 500px; border-radius: 10px; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; font-weight: bold; }
        input, select { width: 100%; padding: 9px; border: 1px solid #ddd; border-radius: 5px; }
        .close { float: right; font-size: 28px; cursor: pointer; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>💼 Salesmen</h1>
        <div>
            <a href="{{ url_for('dashboard') }}">Dashboard</a>
            <a href="{{ url_for('logout') }}">Logout</a>
        </div>
    </div>
    <div class="container">
        <div class="header">
            <h2>Salesman Management</h2>
            <button class="btn" onclick="document.getElementById('addModal').style.display='block'">+ Add Salesman</button>
        </div>
        <table>
            <tr><th>ID</th><th>Salesman ID</th><th>Gender</th><th>Contact</th><th>Commission</th><th>Actions</th></tr>
            {% for s in salesmen %}
            <tr>
                <td>{{ s.SIDNum }}</td>
                <td>{{ s.SalesmanID }}</td>
                <td>{{ s.Gender or '—' }}</td>
                <td>{{ s.ContactNoEmail or '—' }}</td>
                <td>{{ "%.2f"|format(s.Commission or 0) }}%</td>
                <td><a href="{{ url_for('delete_salesman', id=s.SIDNum) }}" class="btn btn-danger" onclick="return confirm('Delete?')">Delete</a></td>
            </tr>
            {% endfor %}
        </table>
    </div>
    <div id="addModal" class="modal">
        <div class="modal-content">
            <span class="close" onclick="document.getElementById('addModal').style.display='none'">&times;</span>
            <h2 style="margin-bottom:20px;">Add Salesman</h2>
            <form method="POST" action="{{ url_for('add_salesman') }}">
                <div class="form-group"><label>Salesman ID</label><input type="text" name="salesman_id" required></div>
                <div class="form-group"><label>Gender</label><select name="gender"><option value="">Select</option><option>Male</option><option>Female</option></select></div>
                <div class="form-group"><label>Birth Date</label><input type="date" name="birth_date"></div>
                <div class="form-group"><label>Contact/Email</label><input type="text" name="contact"></div>
                <div class="form-group"><label>Commission (%)</label><input type="number" step="0.01" name="commission" value="0"></div>
                <button type="submit" class="btn" style="width:100%;">Add Salesman</button>
            </form>
        </div>
    </div>
</body>
</html>'''
    return render_template_string(template, salesmen=salesmen)


@app.route('/add_salesman', methods=['POST'])
@login_required
def add_salesman():
    db = get_db()
    db.execute('''INSERT INTO SalesMan (SalesmanID, Gender, BirthDate, ContactNoEmail, Commission)
                  VALUES (?, ?, ?, ?, ?)''',
               (request.form['salesman_id'], request.form.get('gender'),
                request.form.get('birth_date'), request.form.get('contact'),
                request.form.get('commission', 0)))
    db.commit()
    db.close()
    flash('Salesman added successfully!', 'success')
    return redirect(url_for('salesmen'))


@app.route('/delete_salesman/<int:id>')
@login_required
def delete_salesman(id):
    db = get_db()
    db.execute('DELETE FROM SalesMan WHERE SIDNum = ?', (id,))
    db.commit()
    db.close()
    flash('Salesman deleted successfully!', 'success')
    return redirect(url_for('salesmen'))


# ── Users ─────────────────────────────────────────────────────────────────────

@app.route('/users')
@admin_required
def users():
    db = get_db()
    users_list = db.execute('SELECT UserID, UserName, UserPosition FROM User ORDER BY UserID DESC').fetchall()
    db.close()

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>Users</title>
    <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body { font-family:Arial,sans-serif; background:#f4f4f4; }
        .navbar { background:#333; color:white; padding:15px 30px; display:flex; justify-content:space-between; align-items:center; }
        .navbar a { color:white; text-decoration:none; margin-left:20px; }
        .container { padding:30px; max-width:960px; margin:0 auto; }
        .header { display:flex; justify-content:space-between; align-items:center; margin-bottom:20px; }
        .btn { padding:10px 20px; background:#667eea; color:white; border:none; border-radius:5px; cursor:pointer; text-decoration:none; display:inline-block; font-size:14px; }
        .btn:hover { background:#5568d3; }
        .btn-danger { background:#dc3545; padding:6px 12px; font-size:13px; }
        .btn-danger:hover { background:#c82333; }
        .btn-edit { background:#17a2b8; padding:6px 12px; font-size:13px; margin-right:6px; }
        .btn-edit:hover { background:#138496; }
        table { width:100%; background:white; border-radius:10px; overflow:hidden; box-shadow:0 2px 10px rgba(0,0,0,0.1); border-collapse:collapse; }
        th { background:#667eea; color:white; padding:12px 15px; text-align:left; }
        td { padding:10px 15px; border-bottom:1px solid #eee; vertical-align:middle; }
        tr:hover { background:#f8f9fa; }
        .modal { display:none; position:fixed; top:0; left:0; width:100%; height:100%; background:rgba(0,0,0,0.5); z-index:1000; overflow-y:auto; }
        .modal-content { background:white; margin:60px auto; padding:30px; width:90%; max-width:480px; border-radius:12px; }
        .form-group { margin-bottom:15px; }
        label { display:block; margin-bottom:5px; font-weight:bold; font-size:14px; }
        input, select { width:100%; padding:10px; border:1.5px solid #ddd; border-radius:6px; font-size:14px; }
        input:focus, select:focus { border-color:#667eea; outline:none; }
        .close-btn { float:right; font-size:26px; cursor:pointer; color:#aaa; background:none; border:none; line-height:1; }
        .close-btn:hover { color:#333; }
        .alert { padding:12px; margin-bottom:15px; border-radius:5px; font-size:14px; }
        .alert-success { background:#d4edda; color:#155724; }
        .alert-danger { background:#f8d7da; color:#721c24; }
        .badge { padding:3px 10px; border-radius:4px; font-size:12px; font-weight:bold; }
        .badge-admin { background:#667eea; color:white; }
        .badge-user { background:#6c757d; color:white; }
        .badge-salesman { background:#28a745; color:white; }
        .badge-superuser { background:#fd7e14; color:white; }
        .hint { font-size:12px; color:#999; margin-top:4px; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>🔐 User Management</h1>
        <div>
            <a href="{{ url_for('dashboard') }}">Dashboard</a>
            <a href="{{ url_for('login_history') }}">Login History</a>
            <a href="{{ url_for('logout') }}">Logout</a>
        </div>
    </div>
    <div class="container">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}{% for category, message in messages %}
                <div class="alert alert-{{ category }}">{{ message }}</div>
            {% endfor %}{% endif %}
        {% endwith %}
        <div class="header">
            <h2>All Users ({{ users|length }})</h2>
            <button class="btn" onclick="openModal('addModal')">+ Add User</button>
        </div>
        <table>
            <tr><th>ID</th><th>Username</th><th>Position</th><th>Actions</th></tr>
            {% for u in users %}
            <tr>
                <td>{{ u.UserID }}</td>
                <td><strong>{{ u.UserName }}</strong></td>
                <td><span class="badge badge-{{ u.UserPosition|lower }}">{{ u.UserPosition }}</span></td>
                <td>
                    {% if u.UserName != 'admin' %}
                    <button class="btn btn-edit"
                        onclick="openEdit({{ u.UserID }}, '{{ u.UserName }}', '{{ u.UserPosition }}')">
                        ✏️ Edit
                    </button>
                    <a href="{{ url_for('delete_user', id=u.UserID) }}" class="btn btn-danger"
                        onclick="return confirm('Delete user {{ u.UserName }}?')">🗑 Delete</a>
                    {% else %}
                    <span style="color:#aaa;font-size:13px;">Protected</span>
                    {% endif %}
                </td>
            </tr>
            {% endfor %}
        </table>
    </div>

    <!-- Add User Modal -->
    <div id="addModal" class="modal">
        <div class="modal-content">
            <button class="close-btn" onclick="closeModal('addModal')">&times;</button>
            <h2 style="margin-bottom:20px;">➕ Add New User</h2>
            <form method="POST" action="{{ url_for('add_user') }}">
                <div class="form-group">
                    <label>Username</label>
                    <input type="text" name="username" required placeholder="Enter username">
                </div>
                <div class="form-group">
                    <label>Password</label>
                    <input type="password" name="password" required minlength="6" placeholder="Min 6 characters">
                </div>
                <div class="form-group">
                    <label>Position</label>
                    <select name="position" required>
                        <option value="User">User</option>
                        <option value="Salesman">Salesman</option>
                        <option value="SuperUser">Super User</option>
                        <option value="Admin">Admin</option>
                    </select>
                </div>
                <button type="submit" class="btn" style="width:100%;padding:12px;font-size:15px;">Add User</button>
            </form>
        </div>
    </div>

    <!-- Edit User Modal -->
    <div id="editModal" class="modal">
        <div class="modal-content">
            <button class="close-btn" onclick="closeModal('editModal')">&times;</button>
            <h2 style="margin-bottom:20px;">✏️ Edit User</h2>
            <form method="POST" action="{{ url_for('edit_user') }}">
                <input type="hidden" name="user_id" id="editUserId">
                <div class="form-group">
                    <label>Username</label>
                    <input type="text" name="username" id="editUsername" required>
                </div>
                <div class="form-group">
                    <label>New Password</label>
                    <input type="password" name="password" id="editPassword" minlength="6" placeholder="Leave empty to keep current">
                    <div class="hint">Leave blank to keep the current password</div>
                </div>
                <div class="form-group">
                    <label>Position</label>
                    <select name="position" id="editPosition" required>
                        <option value="User">User</option>
                        <option value="Salesman">Salesman</option>
                        <option value="SuperUser">Super User</option>
                        <option value="Admin">Admin</option>
                    </select>
                </div>
                <button type="submit" class="btn" style="width:100%;padding:12px;font-size:15px;background:#17a2b8;">💾 Save Changes</button>
            </form>
        </div>
    </div>

    <script>
        function openModal(id) {
            document.getElementById(id).style.display = 'block';
            document.body.style.overflow = 'hidden';
        }
        function closeModal(id) {
            document.getElementById(id).style.display = 'none';
            document.body.style.overflow = '';
        }
        function openEdit(uid, uname, upos) {
            document.getElementById('editUserId').value = uid;
            document.getElementById('editUsername').value = uname;
            document.getElementById('editPassword').value = '';
            document.getElementById('editPosition').value = upos;
            openModal('editModal');
        }
        // Close on overlay click
        ['addModal','editModal'].forEach(id => {
            document.getElementById(id).addEventListener('click', function(e) {
                if (e.target === this) closeModal(id);
            });
        });
    </script>
</body>
</html>'''
    return render_template_string(template, users=users_list)


@app.route('/add_user', methods=['POST'])
@admin_required
def add_user():
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()
    position = request.form.get('position', '').strip()

    if not username or not password:
        flash('Username and password are required.', 'danger')
        return redirect(url_for('users'))

    if position not in ('Admin', 'User', 'Salesman', 'SuperUser'):
        flash('Invalid position selected.', 'danger')
        return redirect(url_for('users'))

    if len(password) < 6:
        flash('Password must be at least 6 characters.', 'danger')
        return redirect(url_for('users'))

    db = get_db()
    existing = db.execute('SELECT UserID FROM User WHERE UserName = ?', (username,)).fetchone()
    if existing:
        flash(f'Username "{username}" already exists!', 'danger')
        db.close()
        return redirect(url_for('users'))

    hashed_password = generate_password_hash(password)
    db.execute('INSERT INTO User (UserName, UserPassword, UserPosition) VALUES (?, ?, ?)',
               (username, hashed_password, position))
    db.commit()
    db.close()
    flash(f'✅ User "{username}" added successfully!', 'success')
    return redirect(url_for('users'))


@app.route('/edit_user', methods=['POST'])
@admin_required
def edit_user():
    user_id  = request.form.get('user_id', '').strip()
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()
    position = request.form.get('position', '').strip()

    if not user_id or not username:
        flash('Missing required fields.', 'danger')
        return redirect(url_for('users'))

    if position not in ('Admin', 'User', 'Salesman', 'SuperUser'):
        flash('Invalid position selected.', 'danger')
        return redirect(url_for('users'))

    db = get_db()
    # Prevent changing admin username
    existing = db.execute('SELECT UserName FROM User WHERE UserID = ?', (user_id,)).fetchone()
    if not existing:
        flash('User not found.', 'danger')
        db.close()
        return redirect(url_for('users'))

    if existing['UserName'] == 'admin' and username != 'admin':
        flash('Cannot change the admin username.', 'danger')
        db.close()
        return redirect(url_for('users'))

    # Check username uniqueness (exclude current user)
    dup = db.execute('SELECT UserID FROM User WHERE UserName = ? AND UserID != ?', (username, user_id)).fetchone()
    if dup:
        flash(f'Username "{username}" is already taken.', 'danger')
        db.close()
        return redirect(url_for('users'))

    try:
        if password:
            if len(password) < 6:
                flash('Password must be at least 6 characters.', 'danger')
                db.close()
                return redirect(url_for('users'))
            hashed = generate_password_hash(password)
            db.execute('UPDATE User SET UserName=?, UserPassword=?, UserPosition=? WHERE UserID=?',
                       (username, hashed, position, user_id))
        else:
            db.execute('UPDATE User SET UserName=?, UserPosition=? WHERE UserID=?',
                       (username, position, user_id))
        db.commit()
        flash(f'✅ User "{username}" updated successfully!', 'success')
    except Exception as e:
        db.rollback()
        flash(f'Error updating user: {str(e)}', 'danger')
    finally:
        db.close()
    return redirect(url_for('users'))


@app.route('/delete_user/<int:id>')
@admin_required
def delete_user(id):
    db = get_db()
    try:
        user = db.execute('SELECT UserName FROM User WHERE UserID = ?', (id,)).fetchone()
        if not user:
            flash('User not found.', 'danger')
        elif user['UserName'] == 'admin':
            flash('Cannot delete the admin user!', 'danger')
        else:
            db.execute('DELETE FROM User WHERE UserID = ?', (id,))
            db.commit()
            flash('✅ User deleted successfully!', 'success')
    except Exception as e:
        db.rollback()
        flash(f'Error: {str(e)}', 'danger')
    finally:
        db.close()
    return redirect(url_for('users'))




# ══════════════════════════════════════════════════════════════════════════════
#  NEW ROUTES ADDED
# ══════════════════════════════════════════════════════════════════════════════

# ── User Shop (simplified for regular User role) ──────────────────────────────

@app.route('/user_shop', methods=['GET', 'POST'])
@login_required
def user_shop():
    if session.get('user_position') not in ('User',):
        return redirect(url_for('shop'))

    if request.method == 'POST':
        action = request.form.get('action', 'checkout')

        if action == 'checkout':
            # Show checkout page with cart data
            cart_json = request.form.get('cart_data', '{}')
            return redirect(url_for('user_checkout') + '?cart=' + cart_json)

    db = get_db()
    products_raw = db.execute('''
        SELECT p.*, s.SubcategoryName FROM Products p
        LEFT JOIN Subcategory s ON p.SupCategoryID = s.SubcategoryID
        WHERE p.OpeningStock > 0
        ORDER BY p.PrName
    ''').fetchall()
    discounts = db.execute('SELECT PrName, Discount, SellPrice FROM Products WHERE Discount > 0 ORDER BY Discount DESC').fetchall()
    db.close()

    products = []
    for p in products_raw:
        d = dict(p)
        if d.get('ImageData'):
            import base64
            d['ImageData'] = base64.b64encode(d['ImageData']).decode('utf-8')
        products.append(d)

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>🛍️ Shop</title>
    <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body { font-family:Arial,sans-serif; background:#f0f2f5; }
        .navbar {
            background:linear-gradient(135deg,#667eea 0%,#764ba2 100%);
            color:white; padding:16px 32px;
            display:flex; justify-content:space-between; align-items:center;
        }
        .navbar h1 { font-size:22px; }
        .navbar a { color:white; text-decoration:none; margin-left:16px; font-size:14px; }
        .navbar .cart-badge {
            background:#ff6b6b; color:white; border-radius:50%;
            padding:2px 7px; font-size:12px; font-weight:bold; margin-left:4px;
        }

        /* ── Discount Section ── */
        .discount-section {
            background:linear-gradient(135deg,#1a1a2e 0%,#16213e 50%,#0f3460 100%);
            padding:28px 32px; color:white;
        }
        .discount-header {
            display:flex; align-items:center; gap:16px; margin-bottom:22px;
        }
        .fire-icon { font-size:44px; animation:pulse 1.5s infinite; }
        @keyframes pulse { 0%,100%{transform:scale(1);} 50%{transform:scale(1.15);} }
        .discount-title { font-size:24px; font-weight:bold; margin:0; }
        .discount-sub { font-size:13px; opacity:0.7; margin:4px 0 0; }
        .discount-cards {
            display:flex; gap:16px; flex-wrap:wrap;
        }
        .discount-card {
            background:rgba(255,255,255,0.08);
            border:1.5px solid rgba(255,107,107,0.5);
            border-radius:14px; padding:18px 22px; min-width:180px;
            transition:transform 0.2s,background 0.2s;
            position:relative; overflow:hidden;
        }
        .discount-card::before {
            content:''; position:absolute; top:0; left:0; right:0; height:3px;
            background:linear-gradient(90deg,#ff6b6b,#ffd93d);
        }
        .discount-card:hover { transform:translateY(-4px); background:rgba(255,255,255,0.13); }
        .discount-pct {
            font-size:28px; font-weight:900; color:#ffd93d;
            line-height:1; margin-bottom:8px;
        }
        .discount-name { font-size:15px; font-weight:bold; margin-bottom:10px; opacity:0.95; }
        .discount-prices { display:flex; align-items:center; gap:10px; margin-bottom:6px; }
        .old-price { text-decoration:line-through; opacity:0.5; font-size:13px; }
        .new-price { font-size:20px; font-weight:bold; color:#6bcb77; }
        .discount-save {
            font-size:12px; background:rgba(255,107,107,0.25);
            color:#ff9999; padding:3px 10px; border-radius:20px; display:inline-block;
        }

        .container { max-width:1300px; margin:0 auto; padding:32px; }
        .section-title { font-size:20px; font-weight:bold; color:#333; margin-bottom:20px; }
        .products-grid {
            display:grid; grid-template-columns:repeat(auto-fill,minmax(220px,1fr)); gap:22px;
        }
        .product-card {
            background:white; border-radius:14px; overflow:hidden;
            box-shadow:0 2px 12px rgba(0,0,0,0.08);
            transition:transform 0.3s,box-shadow 0.3s;
            display:flex; flex-direction:column;
        }
        .product-card:hover { transform:translateY(-5px); box-shadow:0 10px 28px rgba(0,0,0,0.13); }
        .product-card.in-cart { border:2px solid #667eea; }
        .product-img { width:100%; height:180px; object-fit:cover; }
        .product-no-img { width:100%; height:180px; background:linear-gradient(135deg,#f0f2ff,#e8ecff); display:flex; align-items:center; justify-content:center; font-size:52px; }
        .product-info { padding:16px; flex:1; display:flex; flex-direction:column; }
        .product-cat { font-size:11px; color:#667eea; font-weight:bold; text-transform:uppercase; letter-spacing:1px; margin-bottom:4px; }
        .product-name { font-size:15px; font-weight:bold; color:#222; margin-bottom:8px; }
        .product-desc { font-size:13px; color:#777; flex:1; margin-bottom:12px; }
        .product-footer { display:flex; justify-content:space-between; align-items:center; }
        .product-price { font-size:19px; font-weight:bold; color:#667eea; }
        .product-price.discounted { color:#ee5a24; }
        .original-price { text-decoration:line-through; color:#aaa; font-size:13px; }
        .discount-badge { background:#ff6b6b; color:white; font-size:11px; padding:2px 7px; border-radius:10px; font-weight:bold; margin-bottom:2px; display:inline-block; }
        .add-btn {
            background:linear-gradient(135deg,#667eea,#764ba2);
            color:white; border:none; padding:8px 16px;
            border-radius:8px; font-weight:bold; cursor:pointer; font-size:13px;
        }
        .add-btn.added { background:linear-gradient(135deg,#28a745,#20c997); }
        .qty-ctrl { display:flex; align-items:center; gap:6px; }
        .qty-btn { background:#667eea; color:white; border:none; border-radius:5px; width:26px; height:26px; cursor:pointer; font-size:16px; line-height:1; }

        /* Cart Sidebar */
        .cart-sidebar {
            position:fixed; right:0; top:0; bottom:0; width:340px;
            background:white; box-shadow:-4px 0 20px rgba(0,0,0,0.15);
            display:flex; flex-direction:column;
            transform:translateX(100%); transition:transform 0.3s; z-index:500;
        }
        .cart-sidebar.open { transform:translateX(0); }
        .cart-header { background:linear-gradient(135deg,#667eea,#764ba2); color:white; padding:20px; display:flex; justify-content:space-between; align-items:center; }
        .cart-header h2 { font-size:18px; }
        .cart-close { background:none; border:none; color:white; font-size:24px; cursor:pointer; }
        .cart-items { flex:1; overflow-y:auto; padding:16px; }
        .cart-item { display:flex; justify-content:space-between; align-items:flex-start; padding:10px 0; border-bottom:1px solid #eee; gap:8px; }
        .cart-item-name { font-size:14px; font-weight:bold; color:#333; }
        .cart-item-price { font-size:13px; color:#667eea; font-weight:bold; }
        .remove-btn { background:none; border:none; color:#dc3545; cursor:pointer; font-size:18px; line-height:1; }
        .cart-footer { padding:20px; border-top:2px solid #eee; }
        .cart-total { font-size:20px; font-weight:bold; margin-bottom:16px; }
        .checkout-btn {
            width:200%; padding:16px;
            background:linear-gradient(135deg,#667eea,#764ba2);
            color:white; border:none; border-radius:10px;
            font-size:16px; font-weight:bold; cursor:pointer;
        }
        .cart-fab {
            position:fixed; bottom:30px; right:30px;
            background:linear-gradient(135deg,#667eea,#764ba2);
            color:white; border:none; border-radius:50%;
            width:62px; height:62px; font-size:24px;
            cursor:pointer; box-shadow:0 4px 20px rgba(102,126,234,0.5);
            z-index:400;
        }
        .overlay { display:none; position:fixed; inset:0; background:rgba(0,0,0,0.4); z-index:499; }
        .overlay.active { display:block; }
        .alert { padding:12px; margin-bottom:16px; border-radius:5px; }
        .alert-success { background:#d4edda; color:#155724; }
        .alert-danger { background:#f8d7da; color:#721c24; }
        .empty-state { text-align:center; padding:60px 20px; color:#aaa; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>🛍️ ShopEase</h1>
        <div>
            <span style="font-size:13px;opacity:0.85;">👤 {{ session.username }}</span>
            <a href="{{ url_for('store') }}">🏪 Back to Store</a>
            <a href="{{ url_for('logout') }}">Logout</a>
            <a href="#" onclick="toggleCart(); return false;">
                🛒 Cart <span class="cart-badge" id="cartBadge">0</span>
            </a>
        </div>
    </div>

    {% if discounts %}
    <!-- ═══ DISCOUNT SECTION ═══ -->
    <div class="discount-section">
        <div class="discount-header">
            <span class="fire-icon">🔥</span>
            <div>
                <h2 class="discount-title">Special Offers</h2>
                <p class="discount-sub">Limited time deals — grab them now!</p>
            </div>
        </div>
        <div class="discount-cards">
            {% for d in discounts %}
            <div class="discount-card">
                <div class="discount-pct">-{{ d.Discount|int }}%</div>
                <div class="discount-name">{{ d.PrName }}</div>
                <div class="discount-prices">
                    <span class="old-price">${{ "%.2f"|format(d.SellPrice) }}</span>
                    <span class="new-price">${{ "%.2f"|format(d.SellPrice * (1 - d.Discount/100)) }}</span>
                </div>
                <div class="discount-save">Save ${{ "%.2f"|format(d.SellPrice * d.Discount/100) }}</div>
            </div>
            {% endfor %}
        </div>
    </div>
    {% endif %}

    <div class="container">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}{% for cat, msg in messages %}
                <div class="alert alert-{{ cat }}">{{ msg }}</div>
            {% endfor %}{% endif %}
        {% endwith %}

        {% if products %}
        <p class="section-title">📦 {{ products|length }} Products Available</p>
        <div class="products-grid">
            {% for p in products %}
            <div class="product-card" id="card_{{ p.PrID }}">
                {% if p.ImageData %}
                    <img src="data:{{ p.ImageMime }};base64,{{ p.ImageData }}" class="product-img">
                {% else %}
                    <div class="product-no-img">📦</div>
                {% endif %}
                <div class="product-info">
                    {% if p.SubcategoryName %}
                        <div class="product-cat">{{ p.SubcategoryName }}</div>
                    {% endif %}
                    <div class="product-name">{{ p.PrName }}</div>
                    {% if p.Description %}
                        <div class="product-desc">{{ p.Description[:70] }}{% if p.Description|length > 70 %}...{% endif %}</div>
                    {% endif %}
                    <div class="product-footer">
                        <div>
                            {% if p.Discount and p.Discount > 0 %}
                                <span class="discount-badge">-{{ p.Discount|int }}%</span><br>
                                <span class="original-price">${{ "%.2f"|format(p.SellPrice or 0) }}</span>
                                <div class="product-price discounted">${{ "%.2f"|format((p.SellPrice or 0) * (1 - (p.Discount or 0)/100)) }}</div>
                            {% else %}
                                <div class="product-price">${{ "%.2f"|format(p.SellPrice or 0) }}</div>
                            {% endif %}
                            <div style="font-size:12px;color:#888;">Stock: {{ p.OpeningStock }}</div>
                        </div>
                        <div id="ctrl_{{ p.PrID }}">
                            <button class="add-btn" onclick="addToCart({{ p.PrID }}, '{{ p.PrName|e }}', {{ ((p.SellPrice or 0) * (1 - (p.Discount or 0)/100))|round(2) }}, {{ p.OpeningStock }})">
                                + Add
                            </button>
                        </div>
                    </div>
                </div>
            </div>
            {% endfor %}
        </div>
        {% else %}
        <div class="empty-state">
            <div style="font-size:64px;margin-bottom:16px;">🏪</div>
            <h3>No products available</h3>
        </div>
        {% endif %}
    </div>

    <!-- Cart Overlay -->
    <div class="overlay" id="overlay" onclick="toggleCart()"></div>

    <!-- Cart Sidebar -->
    <div class="cart-sidebar" id="cartSidebar">
        <div class="cart-header">
            <h2>🛒 Your Cart</h2>
            <button class="cart-close" onclick="toggleCart()">×</button>
        </div>
        <div class="cart-items" id="cartItemsDiv">
            <p style="color:#aaa;text-align:center;margin-top:40px;">Cart is empty</p>
            <div class="cart-total">Total: $<span id="cartTotal">0.00</span></div>
            <button class="checkout-btn" onclick="goCheckout()">Proceed to Checkout →</button>
        </div>
        <div class="cart">
            
        </div>
    </div>

    <!-- Floating Cart Button -->
    <button class="cart-fab" onclick="toggleCart()" title="View Cart">🛒</button>

    <script>
        const cart = {};

        function addToCart(pid, name, price, maxStock) {
            if (cart[pid]) {
                if (cart[pid].qty < maxStock) cart[pid].qty++;
            } else {
                cart[pid] = { name, price, qty: 1, maxStock };
                document.getElementById('card_' + pid).classList.add('in-cart');
            }
            updateCtrl(pid);
            renderCart();
        }

        function changeQty(pid, delta) {
            if (!cart[pid]) return;
            cart[pid].qty += delta;
            if (cart[pid].qty <= 0) {
                removeFromCart(pid);
                return;
            }
            if (cart[pid].qty > cart[pid].maxStock) cart[pid].qty = cart[pid].maxStock;
            updateCtrl(pid);
            renderCart();
        }

        function removeFromCart(pid) {
            delete cart[pid];
            document.getElementById('card_' + pid).classList.remove('in-cart');
            const ctrl = document.getElementById('ctrl_' + pid);
            if (ctrl) ctrl.innerHTML = `<button class="add-btn" onclick="addToCart(${pid}, '${pid}', 0, 0)">+ Add</button>`;
            renderCart();
        }

        function updateCtrl(pid) {
            const it = cart[pid];
            if (!it) return;
            const ctrl = document.getElementById('ctrl_' + pid);
            if (!ctrl) return;
            ctrl.innerHTML = `<div class="qty-ctrl">
                <button class="qty-btn" onclick="changeQty(${pid},-1)">−</button>
                <span style="font-weight:bold;min-width:20px;text-align:center;">${it.qty}</span>
                <button class="qty-btn" onclick="changeQty(${pid},1)">+</button>
            </div>`;
        }

        function renderCart() {
            const keys = Object.keys(cart);
            const badge = document.getElementById('cartBadge');
            badge.textContent = keys.reduce((s, k) => s + cart[k].qty, 0);

            const el = document.getElementById('cartItemsDiv');
            if (!keys.length) {
                el.innerHTML = '<p style="color:#aaa;text-align:center;margin-top:40px;">Cart is empty</p>';
                document.getElementById('cartTotal').textContent = '0.00';
                return;
            }

            let html = '', total = 0;
            keys.forEach(pid => {
                const it = cart[pid];
                const sub = it.price * it.qty;
                total += sub;
                html += `<div class="cart-item">
                    <div>
                        <div class="cart-item-name">${it.name}</div>
                        <div class="cart-item-price">$${it.price.toFixed(2)} × ${it.qty} = $${sub.toFixed(2)}</div>
                    </div>
                    <button class="remove-btn" onclick="removeFromCart(${pid})">×</button>
                </div>`;
            });
            el.innerHTML = html;
            document.getElementById('cartTotal').textContent = total.toFixed(2);
        }

        function toggleCart() {
            document.getElementById('cartSidebar').classList.toggle('open');
            document.getElementById('overlay').classList.toggle('active');
        }
function goCheckout() {
    // التحقق من أن السلة ليست فارغة
    if (!Object.keys(cart).length) {
        alert('السلة فارغة! أضف منتجات أولاً.');
        return;
    }

    // تحويل بيانات السلة إلى JSON
    const cartData = JSON.stringify(cart);

    // إرسال المستخدم مباشرة إلى صفحة الدفع بدون طلب تسجيل الدخول
    const form = document.createElement('form');
    form.method = 'POST';
    form.action = '/store_checkout';

    const inp = document.createElement('input');
    inp.type = 'hidden';
    inp.name = 'cart_data';
    inp.value = cartData;

    form.appendChild(inp);
    document.body.appendChild(form);
    form.submit();
}
    </script>
</body>
</html>'''
    return render_template_string(template, products=products, discounts=discounts, session=session)


# ── User Checkout Page ─────────────────────────────────────────────────────────

@app.route('/user_checkout', methods=['GET', 'POST'])
@login_required
def user_checkout():
    if session.get('user_position') not in ('User',):
        return redirect(url_for('shop'))

    if request.method == 'POST':
        cart_json = request.form.get('cart_data', '{}')
        action = request.form.get('action', '')

        if action == 'place_order':
            # Process the order
            import json
            try:
                cart = json.loads(request.form.get('cart_data', '{}'))
            except:
                flash('Invalid cart data.', 'danger')
                return redirect(url_for('user_shop'))

            payment_type = request.form.get('payment_type', 'Cash')
            customer_name = request.form.get('customer_name', '').strip()
            customer_phone = request.form.get('customer_phone', '').strip()

            if not customer_name:
                flash('Please enter your name.', 'danger')
                return redirect(url_for('user_checkout'))

            db = get_db()
            # Find or create customer
            cust = db.execute('SELECT CustID FROM Customer WHERE Custname = ? AND ContactNo = ?',
                              (customer_name, customer_phone)).fetchone()
            if not cust:
                db.execute('INSERT INTO Customer (Custname, ContactNo) VALUES (?, ?)',
                           (customer_name, customer_phone))
                db.commit()
                cust_id = db.execute('SELECT last_insert_rowid() as id').fetchone()['id']
            else:
                cust_id = cust['CustID']

            grand_total = 0.0
            items = []
            for pid_str, item in cart.items():
                pid = int(pid_str)
                product = db.execute('SELECT * FROM Products WHERE PrID = ?', (pid,)).fetchone()
                if product and item.get('qty', 0) > 0:
                    price = item.get('price', product['SellPrice'] or 0)
                    qty = int(item['qty'])
                    grand_total += price * qty
                    items.append({'pid': pid, 'unit_price': price, 'qty': qty})

            if not items:
                flash('No valid products in cart.', 'danger')
                db.close()
                return redirect(url_for('user_shop'))

            now = datetime.now().strftime('%Y-%m-%d')
            c2 = db.cursor()
            c2.execute('''INSERT INTO Invoice (InvDate, CustomerID, GrandTotal, PaymentType, DeliveryMethod)
                         VALUES (?, ?, ?, ?, ?)''',
                       (now, cust_id, grand_total, payment_type, 'Pickup'))
            invoice_id = c2.lastrowid

            for item in items:
                c2.execute('INSERT INTO Invoice_Items (InvID, PrID, UnitPrice, Quantity) VALUES (?, ?, ?, ?)',
                           (invoice_id, item['pid'], item['unit_price'], item['qty']))
                c2.execute('UPDATE Products SET OpeningStock = OpeningStock - ? WHERE PrID = ?',
                           (item['qty'], item['pid']))

            db.commit()
            db.close()

            flash(f'✅ Order placed! Invoice #INV-{invoice_id}. Total: ${grand_total:.2f}', 'success')
            return redirect(url_for('order_success', inv_id=invoice_id))

        # Show checkout page with cart data
        import json
        try:
            cart = json.loads(cart_json)
        except:
            cart = {}

        return render_checkout_page(cart)

    return redirect(url_for('user_shop'))


def render_checkout_page(cart):
    import json
    total = sum(v['price'] * v['qty'] for v in cart.values())
    cart_json = json.dumps(cart)

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>Checkout</title>
    <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body { font-family:Arial,sans-serif; background:#f0f2f5; }
        .navbar {
            background:linear-gradient(135deg,#667eea 0%,#764ba2 100%);
            color:white; padding:16px 32px;
            display:flex; justify-content:space-between; align-items:center;
        }
        .navbar h1 { font-size:22px; }
        .navbar a { color:white; text-decoration:none; margin-left:16px; font-size:14px; }
        .container { max-width:900px; margin:40px auto; padding:0 24px; display:grid; grid-template-columns:1fr 360px; gap:24px; }
        .card { background:white; border-radius:14px; padding:28px; box-shadow:0 2px 14px rgba(0,0,0,0.08); }
        .card h2 { font-size:18px; color:#444; margin-bottom:20px; border-bottom:2px solid #667eea; padding-bottom:10px; }
        .form-group { margin-bottom:16px; }
        label { display:block; margin-bottom:6px; font-weight:bold; font-size:14px; color:#555; }
        input, select { width:100%; padding:11px; border:1.5px solid #ddd; border-radius:8px; font-size:14px; }
        input:focus, select:focus { border-color:#667eea; outline:none; }

        /* Payment Methods */
        .pay-options { display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-top:8px; }
        .pay-option { border:2px solid #ddd; border-radius:10px; padding:16px; cursor:pointer; transition:all 0.2s; text-align:center; }
        .pay-option:hover { border-color:#667eea; background:#f8f9ff; }
        .pay-option.selected { border-color:#667eea; background:#f0f2ff; }
        .pay-option input { display:none; }
        .pay-icon { font-size:32px; margin-bottom:6px; display:block; }
        .pay-label { font-weight:bold; font-size:14px; color:#333; }
        .pay-desc { font-size:12px; color:#888; margin-top:2px; }

        /* Cart Summary */
        .cart-line { display:flex; justify-content:space-between; padding:10px 0; border-bottom:1px solid #eee; font-size:14px; }
        .cart-line:last-child { border-bottom:none; }
        .total-line { display:flex; justify-content:space-between; font-size:20px; font-weight:bold; margin-top:14px; padding-top:14px; border-top:2px solid #333; }
        .place-btn {
            width:100%; padding:15px;
            background:linear-gradient(135deg,#667eea,#764ba2);
            color:white; border:none; border-radius:10px;
            font-size:16px; font-weight:bold; cursor:pointer; margin-top:16px;
        }
        .place-btn:hover { opacity:0.92; }
        .back-link { display:block; text-align:center; margin-top:12px; color:#667eea; text-decoration:none; font-size:14px; }
        .alert { padding:12px; margin-bottom:16px; border-radius:5px; }
        .alert-danger { background:#f8d7da; color:#721c24; }
        @media (max-width:700px) { .container { grid-template-columns:1fr; } }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>🛒 Checkout</h1>
        <div>
            <a href="{{ url_for('user_shop') }}">← Back to Shop</a>
            <a href="{{ url_for('logout') }}">Logout</a>
        </div>
    </div>

    <div class="container">
        <!-- Left: Customer & Payment -->
        <div>
            <div class="card" style="margin-bottom:20px;">
                <h2>👤 Your Details</h2>
                <form method="POST" id="checkoutForm">
                    <input type="hidden" name="action" value="place_order">
                    <input type="hidden" name="cart_data" value="{{ cart_json }}">
                    <div class="form-group">
                        <label>Full Name *</label>
                        <input type="text" name="customer_name" placeholder="Enter your name" required>
                    </div>
                    <div class="form-group">
                        <label>Phone Number</label>
                        <input type="text" name="customer_phone" placeholder="e.g. 07xxxxxxxx">
                    </div>

                    <div class="card" style="margin-top:20px;padding:20px;box-shadow:none;border:1.5px solid #eee;">
                        <h2 style="border:none;padding:0;margin-bottom:16px;">💳 Payment Method</h2>
                        <div class="pay-options">
                            <label class="pay-option selected" id="opt-cash" onclick="selectPay('Cash',this)">
                                <input type="radio" name="payment_type" value="Cash" checked>
                                <span class="pay-icon">💵</span>
                                <div class="pay-label">Cash</div>
                                <div class="pay-desc">Pay in store</div>
                            </label>
                            <label class="pay-option" id="opt-card" onclick="selectPay('Credit Card',this)">
                                <input type="radio" name="payment_type" value="Credit Card">
                                <span class="pay-icon">💳</span>
                                <div class="pay-label">Card</div>
                                <div class="pay-desc">Debit / Credit</div>
                            </label>
                        </div>
                    </div>

                    <button type="submit" class="place-btn">✅ Place Order</button>
                </form>
                <a href="{{ url_for('user_shop') }}" class="back-link">← Continue Shopping</a>
            </div>
        </div>

        <!-- Right: Order Summary -->
        <div>
            <div class="card">
                <h2>🧾 Order Summary</h2>
                {% for pid, item in cart.items() %}
                <div class="cart-line">
                    <span>{{ item.name }} × {{ item.qty }}</span>
                    <span>${{ "%.2f"|format(item.price * item.qty) }}</span>
                </div>
                {% endfor %}
                <div class="total-line">
                    <span>Total</span>
                    <span>${{ "%.2f"|format(total) }}</span>
                </div>
            </div>
        </div>
    </div>

    <script>
        function selectPay(val, el) {
            document.querySelectorAll('.pay-option').forEach(o => o.classList.remove('selected'));
            el.classList.add('selected');
            el.querySelector('input').checked = true;
        }
    </script>
</body>
</html>'''
    return render_template_string(template, cart=cart, total=total, cart_json=cart_json, session=session)


# ── Order Success Page ────────────────────────────────────────────────────────

@app.route('/order_success/<int:inv_id>')
@login_required
def order_success(inv_id):
    db = get_db()
    inv = db.execute('''SELECT i.*, c.Custname FROM Invoice i
                        LEFT JOIN Customer c ON i.CustomerID = c.CustID
                        WHERE i.InvID = ?''', (inv_id,)).fetchone()
    items = db.execute('''SELECT ii.*, p.PrName FROM Invoice_Items ii
                          JOIN Products p ON ii.PrID = p.PrID
                          WHERE ii.InvID = ?''', (inv_id,)).fetchall()
    db.close()

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>Order Confirmed!</title>
    <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body { font-family:Arial,sans-serif; background:#f0f2f5; display:flex; align-items:center; justify-content:center; min-height:100vh; }
        .card { background:white; border-radius:20px; padding:50px 40px; max-width:520px; width:95%; box-shadow:0 10px 40px rgba(0,0,0,0.12); text-align:center; }
        .icon { font-size:72px; margin-bottom:16px; }
        h1 { color:#28a745; font-size:28px; margin-bottom:8px; }
        .inv-num { color:#667eea; font-size:20px; font-weight:bold; margin-bottom:24px; }
        table { width:100%; border-collapse:collapse; margin:20px 0; text-align:left; }
        th { background:#f8f9fa; padding:10px 12px; font-size:13px; color:#555; }
        td { padding:9px 12px; border-bottom:1px solid #eee; font-size:14px; }
        .total { font-size:22px; font-weight:bold; color:#333; margin:12px 0 24px; }
        .btn { display:inline-block; padding:12px 28px; background:linear-gradient(135deg,#667eea,#764ba2); color:white; text-decoration:none; border-radius:10px; font-weight:bold; font-size:15px; }
        .payment-badge { display:inline-block; padding:6px 18px; border-radius:20px; font-weight:bold; font-size:14px; margin-bottom:16px; }
        .cash { background:#d4edda; color:#155724; }
        .card-pay { background:#cce5ff; color:#004085; }
    </style>
</head>
<body>
    <div class="card">
        <div class="icon">🎉</div>
        <h1>Order Confirmed!</h1>
        <div class="inv-num">#INV-{{ inv.InvID }}</div>

        <span class="payment-badge {{ 'cash' if inv.PaymentType == 'Cash' else 'card-pay' }}">
            {{ '💵 Cash Payment' if inv.PaymentType == 'Cash' else '💳 Card Payment' }}
        </span>

        <table>
            <tr><th>Item</th><th>Qty</th><th>Subtotal</th></tr>
            {% for item in items %}
            <tr>
                <td>{{ item.PrName }}</td>
                <td>{{ item.Quantity }}</td>
                <td>${{ "%.2f"|format((item.UnitPrice or 0) * (item.Quantity or 0)) }}</td>
            </tr>
            {% endfor %}
        </table>

        <div class="total">Grand Total: ${{ "%.2f"|format(inv.GrandTotal or 0) }}</div>

        <a href="{{ url_for('user_shop') }}" class="btn">🛍️ Continue Shopping</a>
    </div>
</body>
</html>'''
    return render_template_string(template, inv=inv, items=items)


# ── Manage Discounts (Admin only) ─────────────────────────────────────────────

@app.route('/manage_discounts', methods=['GET', 'POST'])
@admin_required
def manage_discounts():
    if request.method == 'POST':
        db = get_db()
        for key, val in request.form.items():
            if key.startswith('discount_'):
                pid = key.split('_')[1]
                try:
                    discount = float(val)
                    if discount < 0: discount = 0
                    if discount > 100: discount = 100
                    db.execute('UPDATE Products SET Discount = ? WHERE PrID = ?', (discount, pid))
                except:
                    pass
        db.commit()
        db.close()
        flash('✅ Discounts updated successfully!', 'success')
        return redirect(url_for('manage_discounts'))

    db = get_db()
    products = db.execute('SELECT PrID, PrName, SellPrice, Discount FROM Products ORDER BY PrName').fetchall()
    db.close()

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>Manage Discounts</title>
    <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body { font-family:Arial,sans-serif; background:#f4f4f4; }
        .navbar { background:#333; color:white; padding:15px 30px; display:flex; justify-content:space-between; align-items:center; }
        .navbar a { color:white; text-decoration:none; margin-left:20px; }
        .container { padding:30px; max-width:900px; margin:0 auto; }
        .card { background:white; border-radius:12px; padding:28px; box-shadow:0 2px 12px rgba(0,0,0,0.08); }
        .card h2 { margin-bottom:20px; color:#444; font-size:20px; border-bottom:2px solid #667eea; padding-bottom:10px; }
        table { width:100%; border-collapse:collapse; }
        th { background:#667eea; color:white; padding:12px 15px; text-align:left; font-size:14px; }
        td { padding:10px 15px; border-bottom:1px solid #eee; font-size:14px; vertical-align:middle; }
        tr:hover { background:#f8f9fa; }
        .discount-input { width:100px; padding:7px 10px; border:1.5px solid #ddd; border-radius:6px; font-size:14px; text-align:center; }
        .discount-input:focus { border-color:#667eea; outline:none; }
        .preview { font-size:13px; color:#888; }
        .preview .final { color:#28a745; font-weight:bold; }
        .btn { padding:12px 28px; background:linear-gradient(135deg,#667eea,#764ba2); color:white; border:none; border-radius:8px; cursor:pointer; font-size:15px; font-weight:bold; }
        .alert { padding:12px; margin-bottom:16px; border-radius:5px; }
        .alert-success { background:#d4edda; color:#155724; }
        .disc-badge { background:#ff6b6b; color:white; font-size:11px; padding:2px 8px; border-radius:10px; font-weight:bold; }
        .header { display:flex; justify-content:space-between; align-items:center; margin-bottom:20px; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>🏷️ Manage Discounts</h1>
        <div>
            <a href="{{ url_for('dashboard') }}">Dashboard</a>
            <a href="{{ url_for('store') }}">🏪 Store</a>
            <a href="{{ url_for('logout') }}">Logout</a>
        </div>
    </div>
    <div class="container">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}{% for cat, msg in messages %}
                <div class="alert alert-{{ cat }}">{{ msg }}</div>
            {% endfor %}{% endif %}
        {% endwith %}
        <div class="card">
            <div class="header">
                <h2>🏷️ Product Discounts</h2>
                <span style="font-size:13px;color:#888;">Set 0 to remove discount</span>
            </div>
            <form method="POST">
                <table>
                    <tr><th>Product</th><th>Original Price</th><th>Discount %</th><th>Final Price</th></tr>
                    {% for p in products %}
                    <tr>
                        <td><strong>{{ p.PrName }}</strong></td>
                        <td>${{ "%.2f"|format(p.SellPrice or 0) }}</td>
                        <td>
                            <input type="number" class="discount-input"
                                name="discount_{{ p.PrID }}"
                                id="disc_{{ p.PrID }}"
                                value="{{ p.Discount or 0 }}"
                                min="0" max="100" step="0.5"
                                oninput="updatePreview({{ p.PrID }}, {{ p.SellPrice or 0 }})">
                            {% if p.Discount and p.Discount > 0 %}
                                <span class="disc-badge">{{ p.Discount }}%</span>
                            {% endif %}
                        </td>
                        <td>
                            <span id="preview_{{ p.PrID }}" class="final">
                                ${{ "%.2f"|format((p.SellPrice or 0) * (1 - (p.Discount or 0)/100)) }}
                            </span>
                        </td>
                    </tr>
                    {% endfor %}
                </table>
                <div style="margin-top:24px;text-align:right;">
                    <button type="submit" class="btn">💾 Save All Discounts</button>
                </div>
            </form>
        </div>
    </div>
    <script>
        function updatePreview(pid, originalPrice) {
            const disc = parseFloat(document.getElementById('disc_' + pid).value) || 0;
            const final = originalPrice * (1 - disc / 100);
            document.getElementById('preview_' + pid).textContent = '$' + final.toFixed(2);
        }
    </script>
</body>
</html>'''
    return render_template_string(template, products=products)

@admin_required
def categories():
    db = get_db()

    if request.method == 'POST':
        name = request.form['name']
        db.execute("INSERT INTO Subcategory (SubcategoryName) VALUES (?)", (name,))
        db.commit()
        flash('تم إضافة القسم', 'success')

    cats = db.execute("SELECT * FROM Subcategory").fetchall()
    db.close()

    html = '''
    <h2>إدارة الأقسام</h2>
    <form method="POST">
        <input name="name" placeholder="اسم القسم">
        <button>إضافة</button>
    </form>
    <ul>
    {% for c in cats %}
        <li>{{c.SubcategoryName}}</li>
    {% endfor %}
    </ul>
    '''
    return render_template_string(html, cats=cats)
@app.route('/restock', methods=['GET', 'POST'])
@admin_required
def restock():
    if request.method == 'POST':
        db = get_db()
        for key, val in request.form.items():
            if key.startswith('restock_'):
                pid = key.split('_')[1]
                try:
                    qty = int(val)
                    if qty > 0:
                        db.execute('UPDATE Products SET OpeningStock = OpeningStock + ? WHERE PrID = ?', (qty, pid))
                except:
                    pass
        db.commit()
        db.close()
        flash('✅ تم تحديث المخزون بنجاح!', 'success')
        return redirect(url_for('restock'))

    db = get_db()
    products = db.execute('SELECT PrID, PrName, OpeningStock, SellPrice FROM Products ORDER BY OpeningStock ASC').fetchall()
    db.close()

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>إعادة تعبئة المنتجات</title>
    <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body { font-family:Arial,sans-serif; background:#f4f4f4; direction:rtl; }
        .navbar { background:linear-gradient(135deg,#667eea,#764ba2); color:white; padding:15px 30px; display:flex; justify-content:space-between; align-items:center; }
        .navbar a { color:white; text-decoration:none; margin-right:20px; }
        .container { padding:30px; max-width:900px; margin:0 auto; }
        .card { background:white; border-radius:12px; padding:28px; box-shadow:0 2px 12px rgba(0,0,0,0.08); }
        h2 { font-size:20px; color:#444; margin-bottom:20px; border-bottom:2px solid #667eea; padding-bottom:10px; }
        table { width:100%; border-collapse:collapse; }
        th { background:#667eea; color:white; padding:12px 15px; text-align:right; font-size:14px; }
        td { padding:10px 15px; border-bottom:1px solid #eee; font-size:14px; vertical-align:middle; }
        tr:hover { background:#f8f9fa; }
        .stock-input { width:90px; padding:7px 10px; border:1.5px solid #ddd; border-radius:6px; font-size:14px; text-align:center; }
        .stock-input:focus { border-color:#667eea; outline:none; }
        .current-stock { font-weight:bold; padding:4px 10px; border-radius:6px; display:inline-block; }
        .low { background:#f8d7da; color:#721c24; }
        .ok { background:#d4edda; color:#155724; }
        .btn { padding:12px 28px; background:linear-gradient(135deg,#667eea,#764ba2); color:white; border:none; border-radius:8px; cursor:pointer; font-size:15px; font-weight:bold; }
        .alert { padding:12px; margin-bottom:16px; border-radius:5px; }
        .alert-success { background:#d4edda; color:#155724; }
        .alert-danger { background:#f8d7da; color:#721c24; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>📦 إعادة تعبئة المنتجات</h1>
        <div>
            <a href="{{ url_for('dashboard') }}">الرئيسية</a>
            <a href="{{ url_for('products') }}">المنتجات</a>
            <a href="{{ url_for('logout') }}">خروج</a>
        </div>
    </div>
    <div class="container">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}{% for cat, msg in messages %}
                <div class="alert alert-{{ cat }}">{{ msg }}</div>
            {% endfor %}{% endif %}
        {% endwith %}
        <div class="card">
            <h2>📦 إعادة تعبئة المخزون — أدخل الكمية المراد إضافتها</h2>
            <form method="POST">
                <table>
                    <tr><th>المنتج</th><th>المخزون الحالي</th><th>الكمية المضافة</th></tr>
                    {% for p in products %}
                    <tr>
                        <td><strong>{{ p.PrName }}</strong></td>
                        <td>
                            <span class="current-stock {{ 'low' if p.OpeningStock <= 5 else 'ok' }}">
                                {{ p.OpeningStock }}
                            </span>
                        </td>
                        <td>
                            <input type="number" class="stock-input"
                                name="restock_{{ p.PrID }}"
                                value="0" min="0" placeholder="0">
                        </td>
                    </tr>
                    {% endfor %}
                </table>
                <div style="margin-top:24px;text-align:left;">
                    <button type="submit" class="btn">✅ حفظ التعبئة</button>
                </div>
            </form>
        </div>
    </div>
</body>
</html>'''
    return render_template_string(template, products=products)


# ── Manage Discounts (Admin only) ─────────────────────────────────────────────


@app.route('/store_checkout', methods=['GET', 'POST'])
def store_checkout():
    if request.method == 'POST':
        cart_json = request.form.get('cart_data', '{}')
        action = request.form.get('action', '')

        if action == 'place_order':
            try:
                cart = json.loads(request.form.get('cart_data', '{}'))
            except:
                flash('بيانات السلة غير صحيحة.', 'danger')
                return redirect(url_for('store'))

            payment_type = request.form.get('payment_type', 'Cash')
            customer_name = request.form.get('customer_name', '').strip()
            customer_phone = request.form.get('customer_phone', '').strip()
            customer_city = request.form.get('customer_city', '').strip()

            if not customer_name:
                flash('الرجاء إدخال اسمك الكامل.', 'danger')
                return redirect(url_for('store'))

            db = get_db()
            cust = db.execute('SELECT CustID FROM Customer WHERE Custname = ? AND ContactNo = ?',
                              (customer_name, customer_phone)).fetchone()
            if not cust:
                db.execute('INSERT INTO Customer (Custname, ContactNo, City) VALUES (?, ?, ?)',
                           (customer_name, customer_phone, customer_city))
                db.commit()
                cust_id = db.execute('SELECT last_insert_rowid() as id').fetchone()['id']
            else:
                cust_id = cust['CustID']
                if customer_city:
                    db.execute('UPDATE Customer SET City = ? WHERE CustID = ?', (customer_city, cust_id))

            grand_total = 0.0
            items = []
            for pid_str, item in cart.items():
                pid = int(pid_str)
                product = db.execute('SELECT * FROM Products WHERE PrID = ?', (pid,)).fetchone()
                if product and item.get('qty', 0) > 0:
                    price = item.get('price', product['SellPrice'] or 0)
                    qty = int(item['qty'])
                    grand_total += price * qty
                    items.append({'pid': pid, 'unit_price': price, 'qty': qty, 'name': item.get('name', '')})

            if not items:
                flash('لا توجد منتجات صالحة في السلة.', 'danger')
                db.close()
                return redirect(url_for('store'))

            now = datetime.now().strftime('%Y-%m-%d')
            c2 = db.cursor()
            c2.execute('''INSERT INTO Invoice (InvDate, CustomerID, GrandTotal, PaymentType, DeliveryMethod)
                         VALUES (?, ?, ?, ?, ?)''',
                       (now, cust_id, grand_total, payment_type, 'Pickup'))
            invoice_id = c2.lastrowid

            for item in items:
                c2.execute('INSERT INTO Invoice_Items (InvID, PrID, UnitPrice, Quantity) VALUES (?, ?, ?, ?)',
                           (invoice_id, item['pid'], item['unit_price'], item['qty']))
                c2.execute('UPDATE Products SET OpeningStock = OpeningStock - ? WHERE PrID = ?',
                           (item['qty'], item['pid']))

            db.commit()
            db.close()

            # Build WhatsApp notification URL
            whatsapp_url = ''
            if customer_phone:
                phone_clean = customer_phone.replace('+', '').replace('-', '').replace(' ', '')
                if not phone_clean.startswith('964') and phone_clean.startswith('0'):
                    phone_clean = '964' + phone_clean[1:]
                items_text = ', '.join([f"{v['name']} x{v['qty']}" for v in items])
                msg = (f"%E2%9C%85 %D8%AA%D8%A3%D9%83%D9%8A%D8%AF %D8%B7%D9%84%D8%A8%0a"
                       f"%D8%B1%D9%82%D9%85 %D8%A7%D9%84%D8%B7%D9%84%D8%A8: %23INV-{invoice_id}%0a"
                       f"%D8%A7%D9%84%D8%A7%D8%B3%D9%85: {customer_name}%0a"
                       f"%D8%A7%D9%84%D9%85%D9%86%D8%AA%D8%AC%D8%A7%D8%AA: {items_text}%0a"
                       f"%D8%A7%D9%84%D9%85%D8%AC%D9%85%D9%88%D8%B9: ${grand_total:.2f}%0a"
                       f"%D8%B7%D8%B1%D9%8A%D9%82%D8%A9 %D8%A7%D9%84%D8%AF%D9%81%D8%B9: {payment_type}")
                whatsapp_url = f"https://wa.me/{phone_clean}?text={msg}"

            success_tmpl = '''<!DOCTYPE html>
<html dir="rtl">
<head><title>تم الطلب</title><meta charset="UTF-8">
<style>
*{{margin:0;padding:0;box-sizing:border-box;}}
body{{font-family:Arial,sans-serif;background:#f0f2f5;display:flex;align-items:center;justify-content:center;min-height:100vh;direction:rtl;}}
.card{{background:white;border-radius:20px;padding:50px 40px;max-width:540px;width:95%;box-shadow:0 10px 40px rgba(0,0,0,0.12);text-align:center;}}
.icon{{font-size:72px;margin-bottom:16px;}}
h1{{color:#28a745;font-size:28px;margin-bottom:8px;}}
.inv-num{{color:#667eea;font-size:20px;font-weight:bold;margin-bottom:20px;}}
table{{width:100%;border-collapse:collapse;margin:16px 0;text-align:right;}}
th{{background:#f8f9fa;padding:10px 12px;font-size:13px;color:#555;}}
td{{padding:9px 12px;border-bottom:1px solid #eee;font-size:14px;}}
.total{{font-size:22px;font-weight:bold;color:#333;margin:12px 0 24px;}}
.btn{{display:inline-block;padding:12px 28px;background:linear-gradient(135deg,#667eea,#764ba2);color:white;text-decoration:none;border-radius:10px;font-weight:bold;font-size:15px;margin:6px;border:none;cursor:pointer;}}
.wa-btn{{background:linear-gradient(135deg,#25d366,#128c7e)!important;}}
.payment-badge{{display:inline-block;padding:6px 18px;border-radius:20px;font-weight:bold;font-size:14px;margin-bottom:16px;}}
.cash{{background:#d4edda;color:#155724;}}
.card-pay{{background:#cce5ff;color:#004085;}}
</style>
</head>
<body>
<div class="card">
    <div class="icon">🎉</div>
    <h1>تم تأكيد طلبك!</h1>
    <div class="inv-num">#INV-{invoice_id}</div>
    <span class="payment-badge {pay_class}">{pay_icon} {pay_label}</span>
    <table>
        <tr><th>المنتج</th><th>الكمية</th><th>المجموع</th></tr>
        {items_rows}
    </table>
    <div class="total">الإجمالي: ${grand_total:.2f}</div>
    {wa_btn}
    <a href="/store" class="btn">🛍️ متابعة التسوق</a>
</div>
{wa_script}
</body></html>'''

            items_rows = ''.join(
                f'<tr><td>{it["name"]}</td><td>{it["qty"]}</td><td>${it["unit_price"]*it["qty"]:.2f}</td></tr>'
                for it in items
            )
            pay_class = 'cash' if payment_type == 'Cash' else 'card-pay'
            pay_icon = '💵' if payment_type == 'Cash' else '💳'
            pay_label = 'دفع كاش' if payment_type == 'Cash' else 'دفع ببطاقة'
            wa_btn = f'<a href="{whatsapp_url}" target="_blank" class="btn wa-btn">📱 إرسال إشعار واتساب</a><br>' if whatsapp_url else ''
            wa_script = f'<script>setTimeout(()=>window.open("{whatsapp_url}","_blank"),800);</script>' if whatsapp_url else ''

            return success_tmpl.format(
                invoice_id=invoice_id,
                pay_class=pay_class, pay_icon=pay_icon, pay_label=pay_label,
                items_rows=items_rows,
                grand_total=grand_total,
                wa_btn=wa_btn,
                wa_script=wa_script
            )

        # Show checkout form
        try:
            cart = json.loads(cart_json)
        except:
            cart = {}

        # Fetch product images for cart display
        db = get_db()
        product_images = {}
        for pid_str in cart.keys():
            p = db.execute('SELECT PrID, ImageData, ImageMime FROM Products WHERE PrID = ?', (int(pid_str),)).fetchone()
            if p and p['ImageData']:
                product_images[pid_str] = {
                    'img': base64.b64encode(p['ImageData']).decode('utf-8'),
                    'mime': p['ImageMime']
                }
        db.close()

        total = sum(v['price'] * v['qty'] for v in cart.values())
        cart_json_safe = json.dumps(cart)

        checkout_tmpl = '''<!DOCTYPE html>
<html dir="rtl">
<head>
<title>إتمام الطلب</title>
<meta charset="UTF-8">
<style>
*{{margin:0;padding:0;box-sizing:border-box;}}
body{{font-family:Arial,sans-serif;background:#f0f2f5;direction:rtl;}}
.navbar{{background:linear-gradient(135deg,#667eea,#764ba2);color:white;padding:16px 32px;display:flex;justify-content:space-between;align-items:center;}}
.navbar h1{{font-size:22px;}}
.navbar a{{color:white;text-decoration:none;margin-right:16px;font-size:14px;}}
.container{{max-width:960px;margin:32px auto;padding:0 20px;display:grid;grid-template-columns:1fr 360px;gap:24px;}}
.card{{background:white;border-radius:14px;padding:28px;box-shadow:0 2px 14px rgba(0,0,0,0.08);}}
.card h2{{font-size:18px;color:#444;margin-bottom:20px;border-bottom:2px solid #667eea;padding-bottom:10px;}}
.form-group{{margin-bottom:16px;}}
label{{display:block;margin-bottom:6px;font-weight:bold;font-size:14px;color:#555;}}
input,select{{width:100%;padding:11px;border:1.5px solid #ddd;border-radius:8px;font-size:14px;font-family:inherit;direction:rtl;}}
input:focus,select:focus{{border-color:#667eea;outline:none;}}
.pay-options{{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:8px;}}
.pay-option{{border:2px solid #ddd;border-radius:10px;padding:16px;cursor:pointer;transition:all 0.2s;text-align:center;}}
.pay-option:hover{{border-color:#667eea;background:#f8f9ff;}}
.pay-option.selected{{border-color:#667eea;background:#f0f2ff;}}
.pay-option input{{display:none;}}
.pay-icon{{font-size:32px;margin-bottom:6px;display:block;}}
.pay-label{{font-weight:bold;font-size:14px;color:#333;}}
.pay-desc{{font-size:12px;color:#888;margin-top:2px;}}
.cart-item-row{{display:flex;align-items:center;gap:12px;padding:10px 0;border-bottom:1px solid #eee;}}
.cart-item-img{{width:54px;height:54px;border-radius:8px;object-fit:cover;flex-shrink:0;}}
.cart-item-no-img{{width:54px;height:54px;border-radius:8px;background:#f0f2ff;display:flex;align-items:center;justify-content:center;font-size:22px;flex-shrink:0;}}
.cart-item-info{{flex:1;}}
.cart-item-name{{font-size:14px;font-weight:bold;color:#333;}}
.cart-item-sub{{font-size:13px;color:#667eea;font-weight:bold;}}
.total-line{{display:flex;justify-content:space-between;font-size:20px;font-weight:bold;margin-top:14px;padding-top:14px;border-top:2px solid #333;}}
.place-btn{{width:100%;padding:15px;background:linear-gradient(135deg,#667eea,#764ba2);color:white;border:none;border-radius:10px;font-size:16px;font-weight:bold;cursor:pointer;margin-top:16px;}}
.place-btn:hover{{opacity:0.92;}}
.wa-notice{{background:#d4edda;border-radius:8px;padding:10px 14px;font-size:13px;color:#155724;margin-top:8px;display:none;}}
@media(max-width:700px){{.container{{grid-template-columns:1fr;}}}}
</style>
</head>
<body>
<div class="navbar">
    <h1>🛒 إتمام الطلب</h1>
    <div>
        <a href="/store">← العودة للمتجر</a>
        <a href="/logout">خروج</a>
    </div>
</div>
<div class="container">
    <div>
        <div class="card">
            <h2>👤 بياناتك</h2>
            <form method="POST">
                <input type="hidden" name="action" value="place_order">
                <input type="hidden" name="cart_data" value=\'{cart_json_safe}\'>
                <div class="form-group">
                    <label>الاسم الكامل *</label>
                    <input type="text" name="customer_name" placeholder="أدخل اسمك الكامل" required value="{username}">
                </div>
                <div class="form-group">
                    <label>رقم الهاتف</label>
                    <input type="text" name="customer_phone" id="phoneInput" placeholder="مثال: 07xxxxxxxx" oninput="checkPhone(this.value)">
                    <div class="wa-notice" id="waNotice">📱 سيتم إرسال إشعار واتساب إلى هذا الرقم بعد تأكيد الطلب</div>
                </div>
                <div class="form-group">
                    <label>المدينة / المنطقة</label>
                    <input type="text" name="customer_city" placeholder="مثال: بغداد، البصرة...">
                </div>
                <div class="form-group" style="margin-top:20px;">
                    <label style="font-size:16px;margin-bottom:12px;">💳 طريقة الدفع</label>
                    <div class="pay-options">
                        <label class="pay-option selected" id="opt-cash" onclick="selectPay(this)">
                            <input type="radio" name="payment_type" value="Cash" checked>
                            <span class="pay-icon">💵</span>
                            <div class="pay-label">كاش</div>
                            <div class="pay-desc">الدفع عند الاستلام</div>
                        </label>
                        <label class="pay-option" id="opt-card" onclick="selectPay(this)">
                            <input type="radio" name="payment_type" value="Credit Card">
                            <span class="pay-icon">💳</span>
                            <div class="pay-label">بطاقة</div>
                            <div class="pay-desc">ماستر / فيزا</div>
                        </label>
                    </div>
                </div>
                <button type="submit" class="place-btn">✅ تأكيد الطلب الآن</button>
            </form>
        </div>
    </div>
    <div>
        <div class="card">
            <h2>🧾 ملخص الطلب</h2>
            {cart_rows}
            <div class="total-line">
                <span>الإجمالي</span>
                <span>${total:.2f}</span>
            </div>
        </div>
    </div>
</div>
<script>
function selectPay(el) {{
    document.querySelectorAll('.pay-option').forEach(o => o.classList.remove('selected'));
    el.classList.add('selected');
    el.querySelector('input').checked = true;
}}
function checkPhone(val) {{
    const notice = document.getElementById('waNotice');
    notice.style.display = (val && val.replace(/[^0-9]/g,'').length >= 7) ? 'block' : 'none';
}}
</script>
</body></html>'''

        cart_rows = ''
        for pid_str, item in cart.items():
            if pid_str in product_images:
                img_tag = f'<img src="data:{product_images[pid_str]["mime"]};base64,{product_images[pid_str]["img"]}" class="cart-item-img">'
            else:
                img_tag = '<div class="cart-item-no-img">📦</div>'
            sub = item['price'] * item['qty']
            cart_rows += f'''<div class="cart-item-row">
                {img_tag}
                <div class="cart-item-info">
                    <div class="cart-item-name">{item["name"]}</div>
                    <div class="cart-item-sub">${item["price"]:.2f} × {item["qty"]} = ${sub:.2f}</div>
                </div>
            </div>'''

        return checkout_tmpl.format(
            cart_json_safe=cart_json_safe.replace("'", "&#39;"),
            username=session.get('username', ''),
            cart_rows=cart_rows,
            total=total
        )

    return redirect(url_for('store'))


# ── Order Success Page ────────────────────────────────────────────────────────


@app.route('/analytics')
@admin_required
def analytics():
    db = get_db()

    # 1. Monthly revenue (last 12 months)
    monthly_revenue = db.execute('''
        SELECT strftime('%Y-%m', InvDate) as month, 
               COALESCE(SUM(GrandTotal), 0) as revenue,
               COUNT(*) as num_invoices
        FROM Invoice
        GROUP BY strftime('%Y-%m', InvDate)
        ORDER BY month DESC
        LIMIT 12
    ''').fetchall()
    monthly_revenue = list(reversed(monthly_revenue))

    # 2. Top selling products (by quantity)
    top_products = db.execute('''
        SELECT p.PrName, COALESCE(SUM(ii.Quantity), 0) as total_qty,
               COALESCE(SUM(ii.Quantity * ii.UnitPrice), 0) as total_revenue
        FROM Products p
        LEFT JOIN Invoice_Items ii ON p.PrID = ii.PrID
        GROUP BY p.PrID, p.PrName
        ORDER BY total_qty DESC
        LIMIT 8
    ''').fetchall()

    # 3. Current inventory stock levels
    inventory = db.execute('''
        SELECT PrName, OpeningStock, SellPrice
        FROM Products
        ORDER BY OpeningStock DESC
        LIMIT 10
    ''').fetchall()

    # 4. Payment type distribution
    payment_dist = db.execute('''
        SELECT PaymentType, COUNT(*) as count,
               COALESCE(SUM(GrandTotal), 0) as total
        FROM Invoice
        WHERE PaymentType IS NOT NULL
        GROUP BY PaymentType
    ''').fetchall()

    # 5. Login history - unique visitors per day (last 14 days)
    visitors = db.execute('''
        SELECT date(LoginTime) as day,
               COUNT(*) as logins,
               COUNT(DISTINCT UserID) as unique_users
        FROM LoginHistory
        WHERE LoginTime IS NOT NULL
        GROUP BY date(LoginTime)
        ORDER BY day DESC
        LIMIT 14
    ''').fetchall()
    visitors = list(reversed(visitors))

    # 6. Sales by delivery method
    delivery_dist = db.execute('''
        SELECT DeliveryMethod, COUNT(*) as count,
               COALESCE(SUM(GrandTotal), 0) as total
        FROM Invoice
        WHERE DeliveryMethod IS NOT NULL AND DeliveryMethod != ''
        GROUP BY DeliveryMethod
    ''').fetchall()

    # 7. Overall stats
    stats = {
        'total_revenue': db.execute('SELECT COALESCE(SUM(GrandTotal),0) as v FROM Invoice').fetchone()['v'],
        'total_invoices': db.execute('SELECT COUNT(*) as v FROM Invoice').fetchone()['v'],
        'total_products': db.execute('SELECT COUNT(*) as v FROM Products').fetchone()['v'],
        'total_customers': db.execute('SELECT COUNT(*) as v FROM Customer').fetchone()['v'],
        'total_logins': db.execute('SELECT COUNT(*) as v FROM LoginHistory').fetchone()['v'],
        'low_stock': db.execute('SELECT COUNT(*) as v FROM Products WHERE OpeningStock <= 5').fetchone()['v'],
    }
    db.close()

    # Serialize to JSON for JS
    monthly_labels = json.dumps([r['month'] for r in monthly_revenue])
    monthly_rev_data = json.dumps([round(r['revenue'], 2) for r in monthly_revenue])
    monthly_inv_data = json.dumps([r['num_invoices'] for r in monthly_revenue])

    prod_labels = json.dumps([r['PrName'] for r in top_products])
    prod_qty_data = json.dumps([r['total_qty'] for r in top_products])
    prod_rev_data = json.dumps([round(r['total_revenue'], 2) for r in top_products])

    inv_labels = json.dumps([r['PrName'] for r in inventory])
    inv_stock_data = json.dumps([r['OpeningStock'] for r in inventory])

    pay_labels = json.dumps([r['PaymentType'] or 'Unknown' for r in payment_dist])
    pay_data = json.dumps([r['count'] for r in payment_dist])

    vis_labels = json.dumps([r['day'] for r in visitors])
    vis_logins_data = json.dumps([r['logins'] for r in visitors])
    vis_users_data = json.dumps([r['unique_users'] for r in visitors])

    del_labels = json.dumps([r['DeliveryMethod'] for r in delivery_dist])
    del_data = json.dumps([r['count'] for r in delivery_dist])

    template = '''<!DOCTYPE html>
<html>
<head>
    <title>Analytics - Inventory System</title>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
    <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body { font-family:Arial,sans-serif; background:#f0f2f5; }
        .navbar {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color:white; padding:15px 30px;
            display:flex; justify-content:space-between; align-items:center;
            box-shadow:0 4px 12px rgba(102,126,234,0.4);
        }
        .navbar h1 { font-size:22px; }
        .navbar a { color:white; text-decoration:none; margin-left:20px; font-size:14px; }
        .navbar a:hover { opacity:0.8; }
        .container { padding:28px; max-width:1400px; margin:0 auto; }

        /* KPI Cards */
        .kpi-row { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:16px; margin-bottom:28px; }
        .kpi-card {
            background:white; border-radius:12px; padding:20px;
            box-shadow:0 2px 10px rgba(0,0,0,0.07);
            display:flex; align-items:center; gap:14px;
        }
        .kpi-icon { font-size:32px; }
        .kpi-value { font-size:24px; font-weight:bold; color:#333; line-height:1; }
        .kpi-label { font-size:12px; color:#888; margin-top:3px; }
        .kpi-card.green .kpi-value { color:#28a745; }
        .kpi-card.red .kpi-value { color:#dc3545; }
        .kpi-card.blue .kpi-value { color:#667eea; }
        .kpi-card.orange .kpi-value { color:#fd7e14; }

        /* Chart Grid */
        .charts-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(480px,1fr)); gap:24px; }
        .chart-card {
            background:white; border-radius:14px; padding:24px;
            box-shadow:0 2px 12px rgba(0,0,0,0.08);
        }
        .chart-card h3 {
            font-size:16px; color:#444; margin-bottom:18px;
            border-bottom:2px solid #667eea; padding-bottom:10px;
        }
        .chart-card.full { grid-column:1/-1; }
        .canvas-wrap { position:relative; height:260px; }
        .page-title { font-size:26px; font-weight:bold; color:#333; margin-bottom:22px; }
        .alert { padding:12px 16px; border-radius:8px; margin-bottom:18px; }
        .alert-info { background:#d1ecf1; color:#0c5460; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>📈 Analytics Dashboard</h1>
        <div>
            <a href="{{ url_for('dashboard') }}">← Dashboard</a>
            <a href="{{ url_for('invoices') }}">Invoices</a>
            <a href="{{ url_for('logout') }}">Logout</a>
        </div>
    </div>
    <div class="container">
        <p class="page-title">📊 Business Analytics & Reports</p>

        <!-- KPI Cards -->
        <div class="kpi-row">
            <div class="kpi-card green">
                <span class="kpi-icon">💰</span>
                <div>
                    <div class="kpi-value">${{ "%.0f"|format(stats.total_revenue) }}</div>
                    <div class="kpi-label">Total Revenue</div>
                </div>
            </div>
            <div class="kpi-card blue">
                <span class="kpi-icon">🧾</span>
                <div>
                    <div class="kpi-value">{{ stats.total_invoices }}</div>
                    <div class="kpi-label">Total Invoices</div>
                </div>
            </div>
            <div class="kpi-card blue">
                <span class="kpi-icon">📦</span>
                <div>
                    <div class="kpi-value">{{ stats.total_products }}</div>
                    <div class="kpi-label">Products</div>
                </div>
            </div>
            <div class="kpi-card blue">
                <span class="kpi-icon">👥</span>
                <div>
                    <div class="kpi-value">{{ stats.total_customers }}</div>
                    <div class="kpi-label">Customers</div>
                </div>
            </div>
            <div class="kpi-card orange">
                <span class="kpi-icon">👁️</span>
                <div>
                    <div class="kpi-value">{{ stats.total_logins }}</div>
                    <div class="kpi-label">Total Logins</div>
                </div>
            </div>
            <div class="kpi-card red">
                <span class="kpi-icon">⚠️</span>
                <div>
                    <div class="kpi-value">{{ stats.low_stock }}</div>
                    <div class="kpi-label">Low Stock Items</div>
                </div>
            </div>
        </div>

        <!-- Charts -->
        <div class="charts-grid">

            <!-- Monthly Revenue -->
            <div class="chart-card full">
                <h3>📅 Monthly Revenue & Invoices</h3>
                <div class="canvas-wrap">
                    <canvas id="monthlyChart"></canvas>
                </div>
            </div>

            <!-- Top Products by Qty -->
            <div class="chart-card">
                <h3>🏆 Top Products (by Quantity Sold)</h3>
                <div class="canvas-wrap">
                    <canvas id="topProdChart"></canvas>
                </div>
            </div>

            <!-- Top Products by Revenue -->
            <div class="chart-card">
                <h3>💵 Top Products (by Revenue)</h3>
                <div class="canvas-wrap">
                    <canvas id="prodRevChart"></canvas>
                </div>
            </div>

            <!-- Inventory Stock -->
            <div class="chart-card">
                <h3>📦 Current Inventory Stock Levels</h3>
                <div class="canvas-wrap">
                    <canvas id="inventoryChart"></canvas>
                </div>
            </div>

            <!-- Payment Distribution -->
            <div class="chart-card">
                <h3>💳 Payment Method Distribution</h3>
                <div class="canvas-wrap" style="height:220px;">
                    <canvas id="paymentChart"></canvas>
                </div>
            </div>

            <!-- Delivery Method -->
            <div class="chart-card">
                <h3>🚚 Delivery Method Distribution</h3>
                <div class="canvas-wrap" style="height:220px;">
                    <canvas id="deliveryChart"></canvas>
                </div>
            </div>

            <!-- Visitor / Login Stats -->
            <div class="chart-card full">
                <h3>👁️ Daily Visitors & Logins (Last 14 Days)</h3>
                <div class="canvas-wrap">
                    <canvas id="visitorsChart"></canvas>
                </div>
            </div>

        </div>
    </div>

<script>
const COLORS = [
    '#667eea','#764ba2','#f093fb','#4facfe','#43e97b','#fa709a',
    '#fee140','#30cfd0','#a18cd1','#fda085'
];

// 1. Monthly Revenue (combined bar + line)
new Chart(document.getElementById('monthlyChart'), {
    type: 'bar',
    data: {
        labels: {{ monthly_labels|safe }},
        datasets: [
            {
                label: 'Revenue ($)',
                data: {{ monthly_rev_data|safe }},
                backgroundColor: 'rgba(102,126,234,0.7)',
                borderColor: '#667eea',
                borderWidth: 1.5,
                yAxisID: 'y',
                order: 2
            },
            {
                label: 'Invoices',
                data: {{ monthly_inv_data|safe }},
                type: 'line',
                borderColor: '#fa709a',
                backgroundColor: 'rgba(250,112,154,0.15)',
                borderWidth: 2.5,
                fill: true,
                tension: 0.4,
                pointRadius: 5,
                yAxisID: 'y1',
                order: 1
            }
        ]
    },
    options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { position: 'top' } },
        scales: {
            y: { position:'left', title: { display:true, text:'Revenue ($)' }, beginAtZero:true },
            y1: { position:'right', title: { display:true, text:'# Invoices' }, beginAtZero:true, grid: { drawOnChartArea:false } }
        }
    }
});

// 2. Top Products by Qty
new Chart(document.getElementById('topProdChart'), {
    type: 'bar',
    data: {
        labels: {{ prod_labels|safe }},
        datasets: [{
            label: 'Units Sold',
            data: {{ prod_qty_data|safe }},
            backgroundColor: COLORS,
            borderRadius: 6
        }]
    },
    options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: { ticks: { maxRotation: 35 } }, y: { beginAtZero:true } }
    }
});

// 3. Top Products by Revenue
new Chart(document.getElementById('prodRevChart'), {
    type: 'bar',
    data: {
        labels: {{ prod_labels|safe }},
        datasets: [{
            label: 'Revenue ($)',
            data: {{ prod_rev_data|safe }},
            backgroundColor: COLORS.map(c => c + 'cc'),
            borderColor: COLORS,
            borderWidth: 1.5,
            borderRadius: 6
        }]
    },
    options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: { ticks: { maxRotation: 35 } }, y: { beginAtZero:true } }
    }
});

// 4. Inventory stock
new Chart(document.getElementById('inventoryChart'), {
    type: 'bar',
    data: {
        labels: {{ inv_labels|safe }},
        datasets: [{
            label: 'Stock Qty',
            data: {{ inv_stock_data|safe }},
            backgroundColor: {{ inv_stock_data|safe }}.map(v => v <= 5 ? '#dc3545cc' : v <= 20 ? '#fd7e14cc' : '#28a745cc'),
            borderRadius: 6
        }]
    },
    options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: { ticks: { maxRotation: 35 } }, y: { beginAtZero:true } }
    }
});

// 5. Payment pie
const payLabels = {{ pay_labels|safe }};
new Chart(document.getElementById('paymentChart'), {
    type: 'doughnut',
    data: {
        labels: payLabels.length ? payLabels : ['No Data'],
        datasets: [{ data: {{ pay_data|safe }}.length ? {{ pay_data|safe }} : [1], backgroundColor: COLORS, borderWidth: 2 }]
    },
    options: { responsive:true, maintainAspectRatio:false, plugins:{ legend:{ position:'bottom' } } }
});

// 6. Delivery pie
const delLabels = {{ del_labels|safe }};
new Chart(document.getElementById('deliveryChart'), {
    type: 'doughnut',
    data: {
        labels: delLabels.length ? delLabels : ['No Data'],
        datasets: [{ data: {{ del_data|safe }}.length ? {{ del_data|safe }} : [1], backgroundColor: COLORS.slice(4), borderWidth: 2 }]
    },
    options: { responsive:true, maintainAspectRatio:false, plugins:{ legend:{ position:'bottom' } } }
});

// 7. Visitors line chart
new Chart(document.getElementById('visitorsChart'), {
    type: 'line',
    data: {
        labels: {{ vis_labels|safe }},
        datasets: [
            {
                label: 'Total Logins',
                data: {{ vis_logins_data|safe }},
                borderColor: '#667eea',
                backgroundColor: 'rgba(102,126,234,0.15)',
                fill: true, tension:0.4, borderWidth:2.5, pointRadius:5
            },
            {
                label: 'Unique Users',
                data: {{ vis_users_data|safe }},
                borderColor: '#43e97b',
                backgroundColor: 'rgba(67,233,123,0.15)',
                fill: true, tension:0.4, borderWidth:2.5, pointRadius:5
            }
        ]
    },
    options: {
        responsive:true, maintainAspectRatio:false,
        plugins:{ legend:{ position:'top' } },
        scales:{ y:{ beginAtZero:true } }
    }
});
</script>
</body>
</html>'''
    return render_template_string(template, stats=stats,
        monthly_labels=monthly_labels, monthly_rev_data=monthly_rev_data, monthly_inv_data=monthly_inv_data,
        prod_labels=prod_labels, prod_qty_data=prod_qty_data, prod_rev_data=prod_rev_data,
        inv_labels=inv_labels, inv_stock_data=inv_stock_data,
        pay_labels=pay_labels, pay_data=pay_data,
        vis_labels=vis_labels, vis_logins_data=vis_logins_data, vis_users_data=vis_users_data,
        del_labels=del_labels, del_data=del_data)




@app.route('/categories', methods=['GET', 'POST'])
@admin_required
def categories():
    db = get_db()
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'add':
            name = request.form.get('name', '').strip()
            if name:
                try:
                    db.execute('INSERT INTO Subcategory (SubcategoryName) VALUES (?)', (name,))
                    db.commit()
                    flash('تم اضافة القسم بنجاح!', 'success')
                except Exception:
                    flash('حدث خطأ اثناء الاضافة.', 'danger')
        elif action == 'delete':
            sid = request.form.get('subcategory_id')
            # unlink products first
            db.execute('UPDATE Products SET SupCategoryID = NULL WHERE SupCategoryID = ?', (sid,))
            db.execute('DELETE FROM Subcategory WHERE SubcategoryID = ?', (sid,))
            db.commit()
            flash('تم حذف القسم.', 'success')
        db.close()
        return redirect(url_for('categories'))

    cats = db.execute('''
        SELECT s.SubcategoryID, s.SubcategoryName, COUNT(p.PrID) as product_count
        FROM Subcategory s
        LEFT JOIN Products p ON p.SupCategoryID = s.SubcategoryID
        GROUP BY s.SubcategoryID
        ORDER BY s.SubcategoryName
    ''').fetchall()
    db.close()

    # Emoji map
    EMOJI_MAP = {
        'عطور': '🌸', 'ملابس': '👕', 'احزمة': '👔', 'احذية': '👟',
        'حقائب': '👜', 'اكسسوارات': '💎', 'مستحضرات تجميل': '💄',
        'ساعات': '⌚', 'نظارات': '👓', 'الكترونيات': '📱',
        'مجوهرات': '💍', 'رياضة': '⚽', 'كتب': '📚', 'العاب': '🎮',
        'ادوات منزلية': '🏠', 'غذاء': '🍽️',
    }

    template = """<!DOCTYPE html>
<html dir="rtl">
<head>
    <title>ادارة الاقسام</title>
    <meta charset="UTF-8">
    <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body { font-family:Arial,sans-serif; background:#f4f4f4; direction:rtl; }
        .navbar {
            background:linear-gradient(135deg,#667eea,#764ba2);
            color:white; padding:15px 30px;
            display:flex; justify-content:space-between; align-items:center;
        }
        .navbar h1 { font-size:22px; }
        .navbar a { color:white; text-decoration:none; margin-right:20px; font-size:14px; }
        .navbar a:hover { opacity:0.8; }
        .container { padding:30px; max-width:1100px; margin:0 auto; }

        /* Add card */
        .add-card {
            background:white; border-radius:14px; padding:28px;
            box-shadow:0 2px 14px rgba(0,0,0,0.08); margin-bottom:32px;
        }
        .add-card h3 {
            font-size:17px; color:#444; margin-bottom:18px;
            border-bottom:2px solid #667eea; padding-bottom:10px;
        }
        .add-row { display:flex; gap:12px; align-items:center; }
        .add-input {
            flex:1; padding:12px 16px; border:1.5px solid #ddd;
            border-radius:8px; font-size:15px; font-family:inherit;
        }
        .add-input:focus { border-color:#667eea; outline:none; }
        .btn-add {
            padding:12px 28px;
            background:linear-gradient(135deg,#667eea,#764ba2);
            color:white; border:none; border-radius:8px;
            font-size:15px; font-weight:bold; cursor:pointer;
            white-space:nowrap;
        }
        .btn-add:hover { opacity:0.9; }

        /* Grid */
        .top-bar { display:flex; justify-content:space-between; align-items:center; margin-bottom:20px; }
        .top-bar h2 { font-size:20px; color:#333; }
        .cats-grid {
            display:grid;
            grid-template-columns:repeat(auto-fill,minmax(175px,1fr));
            gap:18px;
        }
        .cat-card {
            background:white; border-radius:14px; padding:24px 16px;
            box-shadow:0 2px 10px rgba(0,0,0,0.07);
            display:flex; flex-direction:column; align-items:center;
            gap:10px; position:relative; text-align:center;
            transition:transform 0.2s,box-shadow 0.2s;
        }
        .cat-card:hover { transform:translateY(-4px); box-shadow:0 8px 24px rgba(0,0,0,0.12); }
        .cat-emoji { font-size:46px; }
        .cat-name { font-size:15px; font-weight:bold; color:#333; }
        .cat-count {
            font-size:12px; color:#667eea;
            background:#f0f2ff; padding:3px 12px; border-radius:20px;
        }
        .btn-del {
            position:absolute; top:10px; left:10px;
            background:#fff0f0; border:none; border-radius:50%;
            width:28px; height:28px; cursor:pointer; font-size:16px;
            color:#dc3545; line-height:1;
            display:flex; align-items:center; justify-content:center;
        }
        .btn-del:hover { background:#f8d7da; }

        .alert { padding:12px 16px; border-radius:8px; margin-bottom:18px; font-size:14px; }
        .alert-success { background:#d4edda; color:#155724; }
        .alert-danger  { background:#f8d7da; color:#721c24; }

        /* Quick presets */
        .presets { display:flex; gap:8px; flex-wrap:wrap; margin-top:10px; }
        .preset-btn {
            padding:6px 14px; border:1.5px dashed #ccc; border-radius:20px;
            background:white; cursor:pointer; font-size:13px; color:#666;
            font-family:inherit;
        }
        .preset-btn:hover { border-color:#667eea; color:#667eea; background:#f0f2ff; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>🏷️ ادارة الاقسام</h1>
        <div>
            <a href="/dashboard">🏠 الرئيسية</a>
            <a href="/products">📦 المنتجات</a>
            <a href="/store">🛍️ المتجر</a>
            <a href="/logout">خروج</a>
        </div>
    </div>
    <div class="container">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}{% for cat2, msg in messages %}
                <div class="alert alert-{{ cat2 }}">{{ msg }}</div>
            {% endfor %}{% endif %}
        {% endwith %}

        <!-- Add New -->
        <div class="add-card">
            <h3>➕ اضافة قسم جديد</h3>
            <form method="POST">
                <input type="hidden" name="action" value="add">
                <div class="add-row">
                    <input type="text" class="add-input" name="name"
                           id="catInput"
                           placeholder="اكتب اسم القسم... مثال: ساعات، مجوهرات، رياضة"
                           required>
                    <button type="submit" class="btn-add">➕ اضافة</button>
                </div>
            </form>
            <div class="presets">
                <span style="font-size:13px;color:#888;line-height:2;">اضافة سريعة:</span>
                {% set quick = ['مجوهرات','رياضة','كتب','العاب','ادوات منزلية','غذاء','عناية شخصية','هدايا'] %}
                {% for q in quick %}
                <button class="preset-btn" onclick="document.getElementById('catInput').value='{{ q }}'">{{ q }}</button>
                {% endfor %}
            </div>
        </div>

        <!-- List -->
        <div class="top-bar">
            <h2>الاقسام الحالية &nbsp;<span style="font-size:15px;color:#888;font-weight:normal;">({{ cats|length }} قسم)</span></h2>
        </div>

        {% if cats %}
        <div class="cats-grid">
            {% for c in cats %}
            <div class="cat-card">
                <!-- Delete button -->
                <form method="POST"
                      onsubmit="return confirm('هل تريد حذف قسم {{ c.SubcategoryName }}؟')">
                    <input type="hidden" name="action" value="delete">
                    <input type="hidden" name="subcategory_id" value="{{ c.SubcategoryID }}">
                    <button type="submit" class="btn-del" title="حذف">×</button>
                </form>

                <div class="cat-emoji">{{ emoji_map.get(c.SubcategoryName, '🏷️') }}</div>
                <div class="cat-name">{{ c.SubcategoryName }}</div>
                <div class="cat-count">{{ c.product_count }} منتج</div>
            </div>
            {% endfor %}
        </div>
        {% else %}
        <div style="text-align:center;padding:60px;color:#aaa;">
            <div style="font-size:64px;margin-bottom:16px;">📂</div>
            <h3>لا توجد اقسام بعد</h3>
            <p>ابدأ باضافة اقسامك من الاعلى</p>
        </div>
        {% endif %}
    </div>
</body>
</html>"""
    return render_template_string(template, cats=cats, emoji_map=EMOJI_MAP)


if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)