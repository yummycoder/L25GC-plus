#!/bin/bash
export NRDC_AMF_N2_IP=192.168.20.2
export NRDC_MRAN_N2_IP=192.168.20.1 NRDC_SRAN_N2_IP=192.168.20.1
export NRDC_UPF_N3_IP=192.168.6.1
export NRDC_MRAN_N3_IP=192.168.6.2 NRDC_SRAN_N3_IP=192.168.6.100
export NRDC_PING_DST=192.168.50.2
export NRDC_SKIP_SEED=1
ip addr show enp10s0 | grep -q 192.168.6.100 || sudo ip addr add 192.168.6.100/24 dev enp10s0
exec go test -v -count=1 "$@" .
