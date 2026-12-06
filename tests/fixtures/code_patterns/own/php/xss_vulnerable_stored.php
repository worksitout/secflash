<?php
// Sample for own-php-xss-value: a row read from the database printed as it was stored (a
// note: where its text came from is not in this file).

function guestbook($db) {
    $html = '';
    $result = mysqli_query($db, 'SELECT name, comment FROM guestbook');
    while ($row = mysqli_fetch_assoc($result)) {
        $comment = $row['comment'];
        $html .= "<div class=\"entry\">{$comment}</div>"; // expect: own-php-xss-value
        echo '<b>' . $row['name'] . '</b>'; // expect: own-php-xss-value
    }
    return $html;
}

function profile($pdo, $id) {
    $statement = $pdo->prepare('SELECT bio FROM members WHERE id = ?');
    $statement->execute([$id]);
    $member = $statement->fetch();
    echo "<p class='bio'>" . $member['bio'] . "</p>"; // expect: own-php-xss-value
}
