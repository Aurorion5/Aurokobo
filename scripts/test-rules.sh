#!/bin/bash
# Replays real lines from the attack slices through Wazuh's rule tester.
set -u
LT="docker exec -i single-node-wazuh.manager-1 /var/ossec/bin/wazuh-logtest -v"
S1=evidence/EV-A-s1-failed-logins.txt
S2=evidence/EV-A-s2-recovery.txt
S3=evidence/EV-A-s3-wallet-spend.txt
RESET=$(grep -h 'POST /rest/user/reset-password' $S2 | head -1)
LOGIN=$(grep -h 'POST /rest/user/login HTTP/1.1" 200' $S2 | head -1)
CHECKOUT=$(grep -h 'POST /rest/basket/6/checkout' $S3 | head -1)
TOPUP=$(grep -h 'PUT /rest/wallet/balance' $S3 | head -1)

echo "== Test 1: password reset alone (expect rule 100100, level 10)"
echo "$RESET" | $LT 2>&1 | grep -A3 'Phase 3'

echo; echo "== Test 2: 7 failed logins then a successful login (expect the LAST block to be rule 100101, level 12)"
{ grep -h 'POST /rest/user/login HTTP/1.1" 401' $S1; echo "$LOGIN"; } | $LT 2>&1 | grep -A3 'Phase 3' | tail -4

echo; echo "== Test 3, control: the successful login alone (expect 31108, level 0)"
echo "$LOGIN" | $LT 2>&1 | grep -A3 'Phase 3'

echo; echo "== Test 4: reset, then checkout, then top-up (expect 100100, then 100102, then 100102)"
{ echo "$RESET"; echo "$CHECKOUT"; echo "$TOPUP"; } | $LT 2>&1 | grep -A3 'Phase 3'

echo; echo "== Test 5, control: checkout alone (expect 31108, level 0)"
echo "$CHECKOUT" | $LT 2>&1 | grep -A3 'Phase 3'