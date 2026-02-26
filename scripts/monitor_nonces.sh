#!/bin/bash
# Monitor nonce table size and alert if too large
# Run via cron: 0 */6 * * * /var/www/secure/scripts/monitor_nonces.sh

MYSQL_USER="opencart"
MYSQL_PASS="strongopass222"
MYSQL_DB="opencart_secure"
THRESHOLD=100000
LOG_FILE="/var/log/license_cleanup.log"

COUNT=$(mysql -u "$MYSQL_USER" -p"$MYSQL_PASS" "$MYSQL_DB" -se "SELECT COUNT(*) FROM oc_request_nonce" 2>&1)

if [[ ! "$COUNT" =~ ^[0-9]+$ ]]; then
    echo "$(date '+%Y-%m-%d %H:%M:%S'): ERROR checking nonce count: $COUNT" >> "$LOG_FILE"
    exit 1
fi

echo "$(date '+%Y-%m-%d %H:%M:%S'): Nonce table size: $COUNT rows" >> "$LOG_FILE"

if [ "$COUNT" -gt "$THRESHOLD" ]; then
    ALERT_MSG="WARNING: oc_request_nonce has $COUNT rows (threshold: $THRESHOLD)"
    echo "$(date '+%Y-%m-%d %H:%M:%S'): $ALERT_MSG" >> "$LOG_FILE"
    
    # Send email alert if mail is available
    if command -v mail &> /dev/null; then
        echo "$ALERT_MSG - Check /var/log/license_cleanup.log for details" | \
            mail -s "License System Alert: High Nonce Count" admin@w-w.top 2>/dev/null || true
    fi
    
    # Could also send to monitoring system here (e.g., curl to alerting endpoint)
fi
