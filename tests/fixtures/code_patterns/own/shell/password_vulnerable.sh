#!/bin/bash
# Backup script with the passwords typed in.
mysqldump -u backup -pW1nter2024 shop > shop.sql  # expect: own-sh-password
mysql -u root --password=Tr0ub4dor shop < fix.sql  # expect: own-sh-password
PGPASSWORD=hunter2x psql -U shop -h db.example.com shop -c "SELECT 1"  # expect: own-sh-password
sshpass -p 'S3cretPass' scp shop.sql backup@files.example.com:/backups/  # expect: own-sh-password
curl -u deploy:Pa55word https://ci.example.com/job/build  # expect: own-sh-password
docker login -u shop -p 9xKq7vLm2 registry.example.com  # expect: own-sh-password
echo 'R00tPass!' | sudo -S systemctl restart shop  # expect: own-sh-password
