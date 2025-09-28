#!/usr/bin/env bash
# Run as root. Sends packets to NFQUEUE 0 for both INPUT and OUTPUT.
# WARNING: This will affect networking. Run only on a safe/test machine.

set -e

# Flush previous rules in these chains (non-destructive but careful)
iptables -I INPUT -j NFQUEUE --queue-num 0
iptables -I OUTPUT -j NFQUEUE --queue-num 0
iptables -I FORWARD -j NFQUEUE --queue-num 0

echo "iptables NFQUEUE rules inserted. Use iptables-clean.sh to remove."
