#!/usr/bin/env bash
set -e

# Remove NFQUEUE rules we inserted earlier
iptables -D INPUT -j NFQUEUE --queue-num 0 || true
iptables -D OUTPUT -j NFQUEUE --queue-num 0 || true
iptables -D FORWARD -j NFQUEUE --queue-num 0 || true

echo "Removed NFQUEUE iptables rules."
