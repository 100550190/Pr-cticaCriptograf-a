
import sqlite3 
import uuid

# Awebomam123_
from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from pathlib import Path
from client import Client

class Database:
    def __init__(self, database):
        self.database = database

    def create_tables(self):
        with sqlite3.connect(self.database) as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS server (
                    phone TEXT NOT NULL,
                    prefix TEXT NOT NULL,
                    id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    hashpw TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    PRIMARY KEY (phone, prefix)
                );
            """)

    def get_user_by_phone(self, prefix,phone):
        with sqlite3.connect(self.database) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM server WHERE phone = ? AND prefix = ?", (phone,prefix))
            return cursor.fetchone()

    def insert_user(self,tel, prefix, name, hashed, timestamp) -> int:
        id_client = str(uuid.uuid4())

        with sqlite3.connect(self.database) as conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO server VALUES(?,?,?,?,?,?)", 
                                (tel, prefix, id_client, name, hashed, timestamp))

        return id_client
    
if __name__ == "__main__":
    # db = Database("users.db")
    # db.create_tables()
    pass