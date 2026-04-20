import re
import secrets
from datetime import datetime, date, timedelta
from functools import wraps
from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session, abort
)
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, FloatField, IntegerField, DateField, SubmitField
from wtforms.validators import DataRequired, Email, NumberRange, Length, ValidationError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import pymysql
from werkzeug.security import generate_password_hash, check_password_hash
import pymysql.cursors

app = Flask(__name__)

# ---- Secret key: random, strong, never printed or exposed ----
app.config['SECRET_KEY'] = secrets.token_hex(32)

# ---- Security settings ----
app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['DEBUG'] = False

csrf = CSRFProtect(app)

# Rate limiting (messages are normal flash messages, not the secret key)
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# ---- Database config (hardcoded – adjust as needed) ----
DB_CONFIG = {
    'host': 'localhost',
    'user': 'root',
    'password': '',
    'database': 'rental_tracker',
    'cursorclass': pymysql.cursors.DictCursor
}

def get_db_connection():
    return pymysql.connect(**DB_CONFIG)

# ---------- Helper functions ----------
def last_day_of_month(year, month):
    if month == 12:
        next_month = date(year+1, 1, 1)
    else:
        next_month = date(year, month+1, 1)
    return (next_month - timedelta(days=1)).day

def safe_due_date(for_month, due_day):
    year, month = for_month.year, for_month.month
    last = last_day_of_month(year, month)
    day = min(due_day, last)
    return date(year, month, day)

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def tenant_belongs_to_user(tenant_id, user_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM tenants WHERE id = %s AND user_id = %s",
                (tenant_id, user_id)
            )
            return cur.fetchone() is not None
    finally:
        conn.close()

def get_tenant_or_404(tenant_id):
    if not tenant_belongs_to_user(tenant_id, session['user_id']):
        abort(403)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM tenants WHERE id = %s", (tenant_id,))
            tenant = cur.fetchone()
            if not tenant:
                abort(404)
            return tenant
    finally:
        conn.close()

def get_current_month_first_day():
    return date.today().replace(day=1)

def is_paid_for_month(tenant_id, target_month_first):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM payments WHERE tenant_id = %s AND for_month = %s",
                (tenant_id, target_month_first)
            )
            return cur.fetchone() is not None
    finally:
        conn.close()

def get_payment_status(tenant):
    current_month_first = get_current_month_first_day()
    if is_paid_for_month(tenant['id'], current_month_first):
        return 'paid'
    today = date.today()
    if today.day > tenant['due_day']:
        return 'late'
    return 'unpaid'

def compute_late_fee_amount(tenant, payment_date, for_month):
    due_date = safe_due_date(for_month, tenant['due_day'])
    if payment_date > due_date:
        return tenant.get('late_fee', 0.00)
    return 0.00

# ---------- Forms ----------
class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=64)])
    password = StringField('Password', validators=[DataRequired(), Length(min=8)])
    confirm = StringField('Confirm Password', validators=[DataRequired()])

    def validate_password(self, field):
        if not re.search(r'\d', field.data):
            raise ValidationError('Password must contain at least one digit.')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', field.data):
            raise ValidationError('Password must contain at least one special character.')

class TenantForm(FlaskForm):
    name = StringField('Name', validators=[DataRequired(), Length(max=100)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    phone = StringField('Phone', validators=[DataRequired(), Length(max=20)])
    property_address = StringField('Property Address', validators=[DataRequired(), Length(max=255)])
    monthly_rent = FloatField('Monthly Rent', validators=[DataRequired(), NumberRange(min=0.01)])
    due_day = IntegerField('Due Day', validators=[DataRequired(), NumberRange(min=1, max=31)])
    late_fee = FloatField('Late Fee', default=0.00, validators=[NumberRange(min=0)])
    submit = SubmitField('Save')

class PaymentForm(FlaskForm):
    amount = FloatField('Amount', validators=[DataRequired(), NumberRange(min=0.01)])
    payment_date = DateField('Payment Date', validators=[DataRequired()])
    for_month = DateField('For Month', validators=[DataRequired()])
    submit = SubmitField('Record Payment')

# ---------- Routes ----------
@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM users WHERE username = %s", (username,))
                user = cur.fetchone()
        finally:
            conn.close()
        if user and check_password_hash(user['password_hash'], password):
            session.permanent = True
            session['user_id'] = user['id']
            session['username'] = user['username']
            flash(f'Welcome back, {username}!', 'success')
            return redirect(url_for('index'))
        else:
            flash('Invalid username or password.', 'danger')
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        if form.password.data != form.confirm.data:
            flash('Passwords do not match.', 'danger')
            return redirect(url_for('register'))
        hashed = generate_password_hash(form.password.data)
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (username, password_hash) VALUES (%s, %s)",
                    (form.username.data, hashed)
                )
                conn.commit()
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('login'))
        except pymysql.err.IntegrityError:
            flash('Username already exists.', 'danger')
        finally:
            conn.close()
    return render_template('register.html', form=form)

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out.', 'info')
    return redirect(url_for('login'))

@app.route('/')
@login_required
def index():
    search_query = request.args.get('search', '').strip()
    status_filter = request.args.get('status', 'all')
    user_id = session['user_id']

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM tenants WHERE user_id = %s ORDER BY name",
                (user_id,)
            )
            tenants = cur.fetchall()
    finally:
        conn.close()

    for tenant in tenants:
        tenant['status'] = get_payment_status(tenant)

    if search_query:
        tenants = [t for t in tenants if search_query.lower() in t['name'].lower()
                   or search_query.lower() in t['property_address'].lower()]
    if status_filter != 'all':
        tenants = [t for t in tenants if t['status'] == status_filter]

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) as total, COALESCE(SUM(monthly_rent),0) as revenue FROM tenants WHERE user_id = %s",
                (user_id,)
            )
            summary = cur.fetchone()
            total_tenants = summary['total']
            total_monthly_revenue = summary['revenue']

            cur.execute("SELECT * FROM tenants WHERE user_id = %s", (user_id,))
            all_tenants = cur.fetchall()
            late_count = sum(1 for t in all_tenants if get_payment_status(t) == 'late')
    finally:
        conn.close()

    return render_template('index.html', tenants=tenants,
                           total_tenants=total_tenants,
                           total_monthly_revenue=total_monthly_revenue,
                           late_count=late_count,
                           search_query=search_query,
                           status_filter=status_filter)

@app.route('/add_tenant', methods=['GET', 'POST'])
@login_required
def add_tenant():
    form = TenantForm()
    if form.validate_on_submit():
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO tenants
                       (name, email, phone, property_address, monthly_rent, due_day, late_fee, user_id)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                    (form.name.data, form.email.data, form.phone.data,
                     form.property_address.data, form.monthly_rent.data,
                     form.due_day.data, form.late_fee.data, session['user_id'])
                )
                conn.commit()
            flash('Tenant added successfully!', 'success')
            return redirect(url_for('index'))
        except Exception as e:
            flash(f'Database error: {e}', 'danger')
        finally:
            conn.close()
    return render_template('add_tenant.html', form=form)

@app.route('/edit_tenant/<int:tenant_id>', methods=['GET', 'POST'])
@login_required
def edit_tenant(tenant_id):
    tenant = get_tenant_or_404(tenant_id)
    form = TenantForm(obj=tenant)
    if form.validate_on_submit():
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """UPDATE tenants SET name=%s, email=%s, phone=%s, property_address=%s,
                       monthly_rent=%s, due_day=%s, late_fee=%s
                       WHERE id=%s AND user_id=%s""",
                    (form.name.data, form.email.data, form.phone.data,
                     form.property_address.data, form.monthly_rent.data,
                     form.due_day.data, form.late_fee.data, tenant_id, session['user_id'])
                )
                conn.commit()
            flash('Tenant updated.', 'success')
            return redirect(url_for('index'))
        except Exception as e:
            flash(f'Error: {e}', 'danger')
        finally:
            conn.close()
    return render_template('edit_tenant.html', form=form, tenant=tenant)

@app.route('/delete_tenant/<int:tenant_id>', methods=['POST'])
@login_required
def delete_tenant(tenant_id):
    if not tenant_belongs_to_user(tenant_id, session['user_id']):
        abort(403)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM tenants WHERE id = %s", (tenant_id,))
            conn.commit()
        flash('Tenant deleted.', 'success')
    except Exception as e:
        flash(f'Error: {e}', 'danger')
    finally:
        conn.close()
    return redirect(url_for('index'))

@app.route('/tenant/<int:tenant_id>/payments')
@login_required
def tenant_payments(tenant_id):
    tenant = get_tenant_or_404(tenant_id)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM payments WHERE tenant_id = %s ORDER BY for_month DESC",
                (tenant_id,)
            )
            payments = cur.fetchall()
    finally:
        conn.close()
    current_status = get_payment_status(tenant)
    current_month_str = get_current_month_first_day().strftime('%B %Y')
    return render_template('tenant_payments.html', tenant=tenant,
                           payments=payments, current_status=current_status,
                           current_month_str=current_month_str)

@app.route('/add_payment/<int:tenant_id>', methods=['GET', 'POST'])
@login_required
def add_payment(tenant_id):
    tenant = get_tenant_or_404(tenant_id)
    form = PaymentForm()
    if form.validate_on_submit():
        amount = form.amount.data
        payment_date = form.payment_date.data
        for_month = form.for_month.data.replace(day=1)
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id FROM payments WHERE tenant_id = %s AND for_month = %s",
                    (tenant_id, for_month)
                )
                if cur.fetchone():
                    flash('Payment already recorded for this month.', 'warning')
                    return redirect(url_for('tenant_payments', tenant_id=tenant_id))
                cur.execute(
                    "INSERT INTO payments (tenant_id, amount, payment_date, for_month) VALUES (%s, %s, %s, %s)",
                    (tenant_id, amount, payment_date, for_month)
                )
                conn.commit()
            flash('Payment recorded.', 'success')
            return redirect(url_for('tenant_payments', tenant_id=tenant_id))
        except Exception as e:
            flash(f'Error: {e}', 'danger')
        finally:
            conn.close()
    suggested = tenant['monthly_rent']
    if date.today().day > tenant['due_day']:
        suggested += tenant.get('late_fee', 0)
    return render_template('add_payment.html', tenant=tenant,
                           form=form, suggested_amount=suggested)

@app.route('/mark_paid/<int:tenant_id>', methods=['POST'])
@login_required
def mark_paid(tenant_id):
    tenant = get_tenant_or_404(tenant_id)
    current_month = get_current_month_first_day()
    payment_date = date.today()
    late_fee = compute_late_fee_amount(tenant, payment_date, current_month)
    total = tenant['monthly_rent'] + late_fee
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM payments WHERE tenant_id = %s AND for_month = %s",
                (tenant_id, current_month)
            )
            if cur.fetchone():
                flash(f'{tenant["name"]} already paid this month.', 'info')
                return redirect(url_for('index'))
            cur.execute(
                "INSERT INTO payments (tenant_id, amount, payment_date, for_month) VALUES (%s, %s, %s, %s)",
                (tenant_id, total, payment_date, current_month)
            )
            conn.commit()
        if late_fee:
            flash(f'Payment recorded with late fee ${late_fee:.2f}.', 'success')
        else:
            flash('Payment recorded.', 'success')
    except Exception as e:
        flash(f'Error: {e}', 'danger')
    finally:
        conn.close()
    return redirect(url_for('index'))

@app.route('/delete_payment/<int:payment_id>', methods=['POST'])
@login_required
def delete_payment(payment_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT p.tenant_id FROM payments p
                   JOIN tenants t ON p.tenant_id = t.id
                   WHERE p.id = %s AND t.user_id = %s""",
                (payment_id, session['user_id'])
            )
            result = cur.fetchone()
            if not result:
                abort(403)
            tenant_id = result['tenant_id']
            cur.execute("DELETE FROM payments WHERE id = %s", (payment_id,))
            conn.commit()
            flash('Payment deleted.', 'success')
            return redirect(url_for('tenant_payments', tenant_id=tenant_id))
    except Exception as e:
        flash(f'Error: {e}', 'danger')
        return redirect(url_for('index'))
    finally:
        conn.close()

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000)