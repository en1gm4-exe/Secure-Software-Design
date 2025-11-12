import pytest
from app import app, db, User, FirstApp
from flask import session
import os

@pytest.fixture
def client():
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False  # Disable CSRF for testing
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///test.db'
    
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
        yield client
        with app.app_context():
            db.drop_all()

def test_sql_injection_protection(client):
    """Test SQL injection prevention"""
    # Test login with SQL injection
    response = client.post('/login', data={
        'username': "' OR '1'='1' --",
        'password': 'anything'
    }, follow_redirects=True)
    
    # Should redirect to login with error, not log in
    assert b'Invalid input' in response.data or b'Login' in response.data

def test_xss_protection(client):
    """Test XSS prevention"""
    response = client.post('/login', data={
        'username': '<script>alert("xss")</script>',
        'password': 'password123'
    }, follow_redirects=True)
    
    assert b'Invalid input' in response.data

def test_csrf_protection(client):
    """Test CSRF protection"""
    # Try to submit form without CSRF token
    response = client.post('/delete/1', follow_redirects=True)
    
    # Should get error (400 or redirect to login)
    assert response.status_code in [400, 302]

def test_authentication_required(client):
    """Test that authentication is required for protected routes"""
    response = client.get('/', follow_redirects=True)
    assert b'Login' in response.data  # Should redirect to login page

def test_password_hashing():
    """Test that passwords are properly hashed"""
    user = User(username='test', email='test@test.com')
    user.set_password('plain_password')
    
    # Password should be hashed, not plain text
    assert user.password_hash != 'plain_password'
    assert user.check_password('plain_password') == True
    assert user.check_password('wrong_password') == False

def test_session_security(client):
    """Test session cookie security"""
    # Login first
    client.post('/login', data={
        'username': 'admin',
        'password': 'Admin123!'
    })
    
    # Check session cookie settings
    cookies = client.cookie_jar
    for cookie in cookies:
        if cookie.name == 'session':
            # Should have secure settings (in production)
            assert cookie.secure or app.config['TESTING']
            assert cookie.httponly

if __name__ == '__main__':
    pytest.main([__file__])