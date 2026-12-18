import configparser
import os

config = configparser.ConfigParser()
config.read("config.ini")


def connect():
    database = config["database"]
<<<<<<< HEAD
    return f"postgresql://{database['user']}:{os.environ['DATABASE_PASSWORD']}@{database['host']}/app?connect_timeout=5"
||||||| 23c442b
    return f"postgresql://{database['user']}:{os.environ['DATABASE_PASSWORD']}@{database['host']}/app"
=======
    return f"postgresql://{database['user']}:{os.environ['DATABASE_PASSWORD']}@{database['host']}/app?sslmode=require"
>>>>>>> feature


if __name__ == "__main__":
<<<<<<< HEAD
    url = connect()
    print(url, flush=True)
||||||| 23c442b
    print(connect())
=======
    url = connect()
    print("url:", url)
>>>>>>> feature
