<?php
// Deliberately vulnerable. Test data for SAST tools, do not deploy.
$db = new mysqli('db', 'root', 'root-password-not-real', 'app'); // hardcoded password

$result = $db->query("SELECT * FROM users WHERE id = " . $_GET['id']); // SQL injection
echo shell_exec('ping -c 1 ' . $_GET['host']); // command injection
include $_GET['page'] . '.php'; // local/remote file inclusion
echo file_get_contents('/srv/files/' . $_GET['file']); // path traversal
$object = unserialize($_COOKIE['session']); // unsafe deserialization
echo "<h1>Hello " . $_GET['name'] . "</h1>"; // XSS
eval($_POST['code']); // code injection
$hash = md5($_POST['password']); // weak password hash
header('Location: ' . $_GET['next']); // open redirect
