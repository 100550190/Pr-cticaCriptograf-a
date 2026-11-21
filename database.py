
import sqlite3 
import uuid

class Database:
    def __init__(self, database):
        self.database = database

    def create_tables(self):
        with sqlite3.connect(self.database) as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS server (
                    tlf TEXT NOT NULL,
                    prefix TEXT NOT NULL,
                    user_id NUMBER NOT NULL,
                    hash_pw TEXT NOT NULL,
                    sign_in_date TEXT NOT NULL,
                    PRIMARY KEY (tlf, prefix)
                );
            """)

    def get_user(self, tel):
        with sqlite3.connect(self.database) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE phone = ?", (tel,))
            return cursor.fetchone()

    def insert_user(self,tel, prefix, hashed, timestamp):
        id = uuid.uuid4().int

        with sqlite3.connect(self.database) as conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO users VALUES(?,?,?,?,?)", 
                                (tel, id, prefix, hashed, timestamp))
    

if __name__ == "__main__":
    db = Database("usuarios.db")
    db.create_tables()