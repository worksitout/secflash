#!/bin/bash
# Nightly report: the SQL is fixed text, the date comes from the script itself.
day=$(date +%F)
mysql -u report shop -e "SELECT count(*) FROM orders WHERE day = '$day'"
psql -c "VACUUM ANALYZE"
sqlite3 /var/lib/shop.db ".backup /backups/shop-$day.db"
