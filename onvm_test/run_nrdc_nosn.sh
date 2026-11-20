#!/bin/bash
export NRDC_AMF_N2_IP=192.168.20.2
export NRDC_MRAN_N2_IP=192.168.20.1 NRDC_SRAN_N2_IP=192.168.20.1
export NRDC_UPF_N3_IP=192.168.6.1
export NRDC_MRAN_N3_IP=192.168.6.2 NRDC_SRAN_N3_IP=192.168.6.100
export NRDC_NEWMASTER_N3_IP=192.168.6.101
export NRDC_PING_DST=192.168.50.2
export NRDC_SKIP_SEED=1

DEV=enp10s0
ip addr show $DEV | grep -q 192.168.6.100 || sudo ip addr add 192.168.6.100/24 dev $DEV
ip addr show $DEV | grep -q 192.168.6.101 || sudo ip addr add 192.168.6.101/24 dev $DEV

# Pre-warm the UPF's neighbor entry for the new-master address (TTL 300s,
# so doing it here covers the switch ~15s into the test): an ARP request
# with sender=6.101 makes upf_u's ARP module learn 6.101's MAC before the
# FAR rewrite points DL traffic there.
if command -v arping > /dev/null; then
  sudo arping -c 2 -w 2 -I $DEV -s 192.168.6.101 192.168.6.1 > /dev/null 2>&1
else
  sudo ip neigh del 192.168.6.1 dev $DEV 2>/dev/null   # force the ping to re-ARP
  ping -c 1 -W 1 -I 192.168.6.101 192.168.6.1 > /dev/null 2>&1
fi

exec go test -v -count=1 -run TestNRDCXnHandoverNoSNChange "$@" .
