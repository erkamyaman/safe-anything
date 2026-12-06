<?php
$q = "SELECT id FROM users WHERE id = $id";
$q2 = "SELECT id
    FROM users WHERE id = $id";
$sql = "SELECT id
    FROM users WHERE id = " . $id;
$stmt = $pdo->prepare('SELECT id FROM users WHERE id = ?');
$q3 = "SELECT $col
    FROM users WHERE id = " . $pdo->quote($id);
$q4 = "SELECT id
    FROM users WHERE name = '${name}' AND id = {$pdo->quote($id)}";
