<?php
$q = "SELECT id FROM users WHERE id = $id";
$q2 = "SELECT id
    FROM users WHERE id = $id";
$sql = "SELECT id
    FROM users WHERE id = " . $id;
$stmt = $pdo->prepare('SELECT id FROM users WHERE id = ?');
