from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, Length, ValidationError
import re
from models import User

def validate_no_sql_injection(form, field):
    """Enhanced SQL injection validator with comment symbol detection"""
    if not field.data:
        return
    
    value = field.data.upper()
    
    # SQL keywords to block
    sql_keywords = [
        'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'UNION', 
        'OR', 'AND', 'WHERE', 'FROM', 'TABLE', 'DATABASE',
        'SCRIPT', 'ALTER', 'CREATE', 'EXEC', 'TRUNCATE', 'JOIN',
        'INTO', 'VALUES', 'SET', 'HAVING', 'GROUP BY', 'ORDER BY'
    ]
    
    # SQL operators and comment patterns
    sql_operators = [
        '=', '!=', '<', '>', '<=', '>=', '<>',
        'LIKE', 'IN', 'BETWEEN', 'EXISTS', 'ALL', 'ANY'
    ]
    
    # SQL comment symbols and patterns
    sql_comments = [
        '--', '/*', '*/', '#'
    ]
    
    # SQL injection patterns
    sql_patterns = [
        "' OR '1'='1", "' OR '1'='1' --", "' OR 1=1 --", 
        "' OR 'a'='a", "';", "\" OR \"1\"=\"1",
        "1; DROP TABLE", "1' UNION SELECT", "1' AND 1=1",
        "1' OR '1'='1' /*", "admin' --", "admin' #"
    ]
    
    # Check for SQL keywords with word boundaries
    for keyword in sql_keywords:
        if re.search(r'\b' + re.escape(keyword) + r'\b', value):
            raise ValidationError('Invalid input: SQL keywords detected.')
    
    # Check for comment symbols
    for comment in sql_comments:
        if comment in value:
            raise ValidationError('Invalid input: SQL comment symbols detected.')
    
    # Check for common SQL injection patterns
    for pattern in sql_patterns:
        if pattern.upper() in value:
            raise ValidationError('Invalid input: Suspicious pattern detected.')
    
    # Check for multiple single quotes (common in SQL injection)
    if value.count("'") > 2:  # Allow reasonable use of apostrophes
        raise ValidationError('Invalid input: Too many quotation marks.')
    
    # Check for semicolons (SQL statement separators)
    if ';' in value:
        raise ValidationError('Invalid input: Semicolons not allowed.')

def validate_no_xss(form, field):
    if field.data:
        xss_patterns = [
            '<script>', '</script>', 'javascript:', 'onload=', 'onerror=',
            'onclick=', 'onmouseover=', 'alert(', 'document.cookie',
            'window.location', 'eval(', 'expression('
        ]
        value = field.data.lower()
        
        for pattern in xss_patterns:
            if pattern in value:
                raise ValidationError('Invalid input detected.')

def validate_no_advanced_injection(form, field):
    """Advanced injection detection including NoSQL and command injection"""
    if not field.data:
        return
    
    value = field.data.upper()
    
    # NoSQL injection patterns
    nosql_patterns = [
        '$WHERE', '$NE', '$EQ', '$GT', '$LT', '$GTE', '$LTE',
        '$IN', '$NIN', '$OR', '$AND', '$NOT', '$EXISTS', '$TYPE',
        '$MOD', '$SIZE', '$REGEX', '$TEXT', '$ELEMMATCH'
    ]
    
    # Command injection patterns
    command_patterns = [
        ';', '|', '&', '&&', '||', '`', '$', '(', ')', 
        '<', '>', '>>', '2>', '2>&1', '> /dev/null'
    ]
    
    # Check for NoSQL injection
    for pattern in nosql_patterns:
        if pattern in value:
            raise ValidationError('Invalid input: NoSQL injection detected.')
    
    # Check for command injection
    for pattern in command_patterns:
        if pattern in value:
            raise ValidationError('Invalid input: Command injection detected.')

def validate_email_security(form, field):
    """Enhanced email validation with security checks"""
    if not field.data:
        return
    
    value = field.data
    
    # Check for email header injection
    header_injection_patterns = [
        '\r', '\n', '%0D', '%0A', '\r\n', '\n\r',
        'CC:', 'BCC:', 'TO:', 'FROM:', 'SUBJECT:'
    ]
    
    for pattern in header_injection_patterns:
        if pattern.upper() in value.upper():
            raise ValidationError('Invalid email: Header injection detected.')
    
    # Check for overly long local part
    local_part = value.split('@')[0] if '@' in value else ''
    if len(local_part) > 64:
        raise ValidationError('Invalid email: Local part too long.')

def validate_phone_security(form, field):
    """Enhanced phone number validation"""
    if not field.data:
        return
    
    value = field.data
    
    # Only allow numbers, spaces, hyphens, plus, and parentheses
    if not re.match(r'^[\d\s\-\+\(\)]+$', value):
        raise ValidationError('Invalid phone number: Only numbers, spaces, hyphens, plus, and parentheses allowed.')
    
    # Remove non-digit characters and check length
    digits_only = re.sub(r'\D', '', value)
    if len(digits_only) < 10 or len(digits_only) > 15:
        raise ValidationError('Invalid phone number: Must be 10-15 digits.')





def validate_safe_characters(form, field):
    if field.data:
        # Allow only alphanumeric, spaces, hyphens, apostrophes, and basic punctuation
        if not re.match(r'^[a-zA-Z0-9\s\-\.\@\_\+]+$', field.data):
            raise ValidationError('Invalid characters detected.')

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(message='Username is required'),
        Length(min=3, max=80, message='Username must be between 3 and 80 characters'),
        validate_no_sql_injection,
        validate_no_advanced_injection,
        validate_no_xss,
        validate_safe_characters
    ])
    
    password = PasswordField('Password', validators=[
        DataRequired(message='Password is required'),
        Length(min=8, max=128, message='Password must be between 8 and 128 characters'),
        validate_no_sql_injection,
        validate_no_advanced_injection,
        validate_no_xss
    ])
    
    submit = SubmitField('Login')

class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(message='Username is required'),
        Length(min=3, max=80, message='Username must be between 3 and 80 characters'),
        validate_no_sql_injection,
        validate_no_advanced_injection,
        validate_no_xss,
        validate_safe_characters
    ])
    
    email = StringField('Email', validators=[
        DataRequired(message='Email is required'),
        Email(message='Please enter a valid email address'),
        Length(max=120, message='Email must be less than 120 characters'),
        validate_no_sql_injection,
        validate_no_advanced_injection,
        validate_no_xss,
        validate_email_security
    ])
    
    password = PasswordField('Password', validators=[
        DataRequired(message='Password is required'),
        Length(min=8, max=128, message='Password must be between 8 and 128 characters'),
        validate_no_sql_injection,
        validate_no_advanced_injection,
        validate_no_xss
    ])
    
    confirm_password = PasswordField('Confirm Password', validators=[
        DataRequired(message='Please confirm your password')
    ])
    
    submit = SubmitField('Sign Up')
    
    def validate_username(self, field):
        if User.query.filter_by(username=field.data).first():
            raise ValidationError('Username already exists.')
    
    def validate_email(self, field):
        if User.query.filter_by(email=field.data).first():
            raise ValidationError('Email already registered.')
    
    def validate_confirm_password(self, field):
        if self.password.data and field.data and self.password.data != field.data:
            raise ValidationError('Passwords do not match.')

class PersonForm(FlaskForm):
    first_name = StringField('First Name', validators=[
        DataRequired(message='First name is required'),
        Length(min=1, max=80, message='First name must be between 1 and 80 characters'),
        validate_no_sql_injection,
        validate_no_advanced_injection,
        validate_no_xss,
        validate_safe_characters
    ])
    
    last_name = StringField('Last Name', validators=[
        Length(max=80, message='Last name must be less than 80 characters'),
        validate_no_sql_injection,
        validate_no_advanced_injection,
        validate_no_xss,
        validate_safe_characters
    ])
    
    email = StringField('Email', validators=[
        Email(message='Please enter a valid email address'),
        Length(max=120, message='Email must be less than 120 characters'),
        validate_no_sql_injection,
        validate_no_advanced_injection,
        validate_no_xss,
        validate_email_security
    ])
    
    phone = StringField('Phone', validators=[
        Length(max=20, message='Phone number must be less than 20 characters'),
        validate_no_sql_injection,
        validate_no_advanced_injection,
        validate_no_xss,
        validate_phone_security
    ])
    
    submit = SubmitField('Add Record')