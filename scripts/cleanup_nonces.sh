#!/bin/bash
# Nonce Cleanup Script - removes old nonces from database
# Run via cron: */15 * * * * /var/www/secure/scripts/cleanup_nonces.sh

MYSQL_USER="opencart"
MYSQL_PASS="strongopass222"
MYSQL_DB="opencart_secure"
LOG_FILE="/var/log/license_cleanup.log"

# Ensure log file exists
touch "$LOG_FILE" 2>/dev/null || LOG_FILE="/tmp/license_cleanup.log"

# Cleanup nonces older than 1 hour (replay window = 60 min)
DELETED=$(mysql -u "$MYSQL_USER" -p"$MYSQL_PASS" "$MYSQL_DB" -se "
    DELETE FROM oc_request_nonce 
    WHERE date_added < DATE_SUB(NOW(), INTERVAL 1 HOUR)
    LIMIT 10000;
    SELECT ROW_COUNT();
" 2>&1 | tail -1)

# Log result
if [[ "$DELETED" =~ ^[0-9]+$ ]]; then
    echo "$(date '+%Y-%m-%d %H:%M:%S'): Cleaned $DELETED nonces older than 1 hour" >> "$LOG_FILE"
else
    echo "$(date '+%Y-%m-%d %H:%M:%S'): ERROR: $DELETED" >> "$LOG_FILE"
fi

# Get current count
COUNT=$(mysql -u "$MYSQL_USER" -p"$MYSQL_PASS" "$MYSQL_DB" -se "SELECT COUNT(*) FROM oc_request_nonce;" 2>/dev/null)
if [[ "$COUNT" =~ ^[0-9]+$ ]] && [ "$COUNT" -gt 100000 ]; then
    echo "$(date '+%Y-%m-%d %H:%M:%S'): WARNING: oc_request_nonce has $COUNT rows (threshold: 100k)" >> "$LOG_FILE"
fi
