
import sqlite3 
import uuid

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
                    hashpw TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    PRIMARY KEY (phone, prefix)
                );
            """)

    def get_user(self, tel):
        with sqlite3.connect(self.database) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM server WHERE phone = ?", (tel,))
            return cursor.fetchone()

    def insert_user(self,tel, prefix, hashed, timestamp):
        id = str(uuid.uuid4())

        with sqlite3.connect(self.database) as conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO server VALUES(?,?,?,?,?)", 
                                (tel, prefix, id, hashed, timestamp))
    

if __name__ == "__main__":
    db = Database("users.db")
    db.create_tables()