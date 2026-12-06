<?php
// Careful version: stored text is escaped on the way out; numbers and dates are printed as
// they are; request data that is only tested, counted or handed to a helper is not printed.
namespace Shop;

function guestbook($db) {
    $html = '';
    $result = mysqli_query($db, 'SELECT id, name, comment, created_at FROM guestbook');
    while ($row = mysqli_fetch_assoc($result)) {
        $comment = htmlspecialchars($row['comment']);
        $html .= "<div class=\"entry\">{$comment}</div>";
        echo '<b>' . htmlspecialchars($row['name']) . '</b>';
        echo '<span>#' . $row['id'] . ' on ' . $row['created_at'] . '</span>';
    }
    return $html;
}

function toolbar() {
    $compact = ($_POST ? $_POST['compact'] : read_setting('compact'));
    $class = ($compact ? " class='compact'" : '');
    echo "<div$class>";
    echo ($_GET['sort'] ? "<a href='?'>Unsorted</a>" : '');
    echo '<p' . (!$_GET['q'] && $compact ? " hidden" : '') . '>';
    $page = $_GET['page'] * page_size();
    $page++;
    echo "<b>$page.</b>";
    echo "<td>" . Html\select('order', order_names(), $_POST['order']) . "</td>";
    echo "<td>" . Html\h($_GET['q']) . "</td>";
    echo "<td>" . theme()->input('q', $_GET['q']) . "</td>";
}
