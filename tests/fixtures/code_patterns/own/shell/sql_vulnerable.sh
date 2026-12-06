#!/bin/bash
# A CGI script that looks an order up.
echo "Content-type: text/plain"
echo

id="${QUERY_STRING#id=}"
mysql -u shop shop -e "SELECT * FROM orders WHERE id = '$id'"  # expect: own-sh-sql
sqlite3 /var/lib/shop.db "DELETE FROM carts WHERE token = '$HTTP_X_CART'"  # expect: own-sh-sql
