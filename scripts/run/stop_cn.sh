#!/bin/bash
# No `set -e`: cleanup must always reach the Mongo drop even if the kill step
# returns non-zero (e.g. a PID already gone). The Mongo NfProfile drop is the
# load-bearing step — SIGKILL never deregisters, so stale profiles otherwise
# accumulate until NF discovery bloats and SMF<->NRF hangs.

NF_PROCESSES="(mgr|amf|nrf|ausf|udm|udr|pcf|nssf|smf|chf|upf)"

echo "Killing NF and test processes..."
pids=$(ps -eo pid,cmd | egrep "$NF_PROCESSES" | egrep -v 'egrep|stop_cn' | awk '{print $1}')
if [ -n "$pids" ]; then
    echo "$pids" | xargs -r sudo kill -9 2>/dev/null || true
fi
sleep 2

echo "Dropping MongoDB collections..."
mongosh --quiet --eval '
db.getSiblingDB("free5gc").NfProfile.drop();
db.getSiblingDB("free5gc").applicationData.influenceData.subsToNotify.drop();
db.getSiblingDB("free5gc").applicationData.subsToNotify.drop();
db.getSiblingDB("free5gc").policyData.subsToNotify.drop();
db.getSiblingDB("free5gc").exposureData.subsToNotify.drop();
'

left=$(mongosh --quiet --eval 'db.getSiblingDB("free5gc").NfProfile.countDocuments({})')
echo "NfProfile documents remaining: ${left}"
echo "Cleanup complete."
