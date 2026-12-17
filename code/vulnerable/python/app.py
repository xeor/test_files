# Deliberately vulnerable. Test data for SAST tools, do not deploy.
import hashlib
import os
import pickle
import sqlite3
import subprocess
import urllib.request

import yaml
from flask import Flask, request, send_file

app = Flask(__name__)
app.config['SECRET_KEY'] = 'hardcoded-flask-secret-key-not-real'  # hardcoded secret
AWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'  # fake, AWS docs example


@app.route('/user')
def user():
    db = sqlite3.connect('app.db')
    return str(db.execute(f"SELECT * FROM users WHERE name = '{request.args['name']}'").fetchall())  # SQL injection


@app.route('/ping')
def ping():
    return subprocess.check_output(f"ping -c 1 {request.args['host']}", shell=True)  # command injection


@app.route('/file')
def file():
    return send_file(os.path.join('/srv/files', request.args['name']))  # path traversal


@app.route('/load', methods=['POST'])
def load():
    return str(pickle.loads(request.data))  # unsafe deserialization


@app.route('/config', methods=['POST'])
def config():
    return str(yaml.load(request.data, Loader=yaml.Loader))  # unsafe YAML


@app.route('/fetch')
def fetch():
    return urllib.request.urlopen(request.args['url']).read()  # SSRF


@app.route('/hash')
def weak_hash():
    return hashlib.md5(request.args['password'].encode()).hexdigest()  # weak hash for passwords


@app.route('/eval')
def calc():
    return str(eval(request.args['expr']))  # code injection


if __name__ == '__main__':
    app.run(host='0.0.0.0', debug=True)  # debug mode exposed
