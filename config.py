"""
Configuration file for the Big Pic application.
Loads environment variables and sets up configuration.
"""

import os
from datetime import timedelta
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

class Config:
    """
    Application configuration class.
    All settings are loaded from environment variables with fallbacks.
    """
    
    # ============ FLASK CONFIG ============
    # Secret key for session management
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'dev-secret-key-change-in-production'
    
    # Debug mode - set to False in production
    DEBUG = os.environ.get('DEBUG', 'True').lower() == 'true'
    
    # ============ DATABASE CONFIG ============
    # Database URL - SQLite for development, PostgreSQL for production
    # Format: sqlite:///instance/course_recommender.db
    # Format: postgresql://user:pass@localhost/dbname
    DATABASE_URL = os.environ.get(
        'DATABASE_URL', 
        'sqlite:///instance/course_recommender.db'
    )
    
    # ============ JWT CONFIG ============
    # JWT secret key - used to sign tokens
    JWT_SECRET_KEY = os.environ.get(
        'JWT_SECRET_KEY', 
        'jwt-secret-key-change-in-production'
    )
    
    # JWT token expiration time
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=1)
    
    # ============ SESSION CONFIG ============
    # Session security settings
    SESSION_COOKIE_SECURE = os.environ.get('PRODUCTION', 'False').lower() == 'true'
    SESSION_COOKIE_HTTPONLY = True
    PERMANENT_SESSION_LIFETIME = timedelta(hours=24)