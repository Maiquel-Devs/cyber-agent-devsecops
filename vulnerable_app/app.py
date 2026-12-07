"""INTENTIONALLY VULNERABLE code. Used only as a fixture for testing the Aegis scanner.

Never use this code in production.
"""

import sqlite3

API_KEY = "sk-live-1234567890abcdef"


def get_user(conn: sqlite3.Connection, user_id):
    query = "SELECT * FROM users WHERE id = " + user_id
    return conn.execute(query).fetchone()


def calculate(expression):
    return eval(expression)
