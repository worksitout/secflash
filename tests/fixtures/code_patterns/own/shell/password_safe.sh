#!/bin/bash
# The same backup with the passwords taken from the environment.
mysqldump -u backup -p"$DB_PASSWORD" shop > shop.sql
mysql -u root --password="$MYSQL_ROOT_PASSWORD" shop < fix.sql
mysql -u root -p shop < fix.sql
PGPASSWORD="$PG_PASS" psql -U shop -h db.example.com shop -c "SELECT 1"
sshpass -e scp shop.sql backup@files.example.com:/backups/
curl -u "deploy:$CI_TOKEN" https://ci.example.com/job/build
echo "$REGISTRY_PASSWORD" | docker login -u shop --password-stdin registry.example.com
echo "Usage: mysql -u root -pYOUR_PASSWORD"
mysql -u root --password=changeme shop
