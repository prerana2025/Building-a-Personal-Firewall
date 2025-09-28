#!/usr/bin/env python3
"""
Personal Firewall — user-space packet filtering using NFQUEUE + Scapy.

Features:
- Block by IP (src/dst)
- Block by port (src/dst) for TCP/UDP
- Allow list
- Monitor vs enforce mode
- Logging to file and console
"""

import json
import os
import signal
import sys
from datetime import datetime

from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP, UDP, raw
import logging
from pythonjsonlogger import jsonlogger

CONFIG_PATH = "config.json"


class PersonalFirewall:
    def __init__(self, config_path=CONFIG_PATH):
        self.load_config(config_path)
        self.nfqueue = NetfilterQueue()
        self.running = False
        self.setup_logger()

    def load_config(self, path):
        if not os.path.exists(path):
            raise FileNotFoundError(f"Config not found: {path}")
        with open(path, "r") as f:
            self.config = json.load(f)

        # normalize lists
        self.blocked_ips = set(self.config.get("blocked_ips", []))
        self.allowed_ips = set(self.config.get("allowed_ips", []))
        self.blocked_ports = set(int(p) for p in self.config.get("blocked_ports", []))
        self.allow_ports = set(int(p) for p in self.config.get("allow_ports", []))
        self.mode = self.config.get("mode", "monitor")
        self.block_tcp = bool(self.config.get("block_tcp", True))
        self.block_udp = bool(self.config.get("block_udp", False))
        self.logfile = self.config.get("logfile", "/var/log/personal_firewall.log")
        self.verbose = bool(self.config.get("verbose", True))

    def setup_logger(self):
        self.logger = logging.getLogger("personal_firewall")
        self.logger.setLevel(logging.DEBUG)
        # file handler
        fh = logging.FileHandler(self.logfile)
        fh.setLevel(logging.INFO)
        fmt = jsonlogger.JsonFormatter('%(asctime)s %(levelname)s %(message)s')
        fh.setFormatter(fmt)
        self.logger.addHandler(fh)
        # console
        ch = logging.StreamHandler(sys.stdout)
        ch.setLevel(logging.DEBUG if self.verbose else logging.INFO)
        ch.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
        self.logger.addHandler(ch)

    def packet_to_dict(self, pkt, verdict):
        """
        Extract human-readable information for logging
        """
        info = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "verdict": verdict,
            "raw_len": len(pkt.get_payload())
        }
        try:
            sc = IP(pkt.get_payload())
            info.update({
                "src": sc.src,
                "dst": sc.dst,
                "proto": sc.proto
            })
            if sc.haslayer(TCP):
                t = sc.getlayer(TCP)
                info.update({
                    "sport": t.sport,
                    "dport": t.dport,
                    "flags": str(t.flags)
                })
            elif sc.haslayer(UDP):
                u = sc.getlayer(UDP)
                info.update({
                    "sport": u.sport,
                    "dport": u.dport
                })
        except Exception as e:
            info["parse_error"] = str(e)
        return info

    def decide_packet(self, pkt):
        """
        Main decision function: returns "ACCEPT" or "DROP"
        """
        verdict = "ACCEPT"
        reason = None

        try:
            sc = IP(pkt.get_payload())
        except Exception:
            # can't parse: accept to avoid breaking network, but log
            reason = "unparseable"
            self.logger.warning(json.dumps({"event": "unparseable_packet"}))
            return verdict, reason

        src = sc.src
        dst = sc.dst

        # Allowed ips (whitelist) overrides other rules
        if src in self.allowed_ips or dst in self.allowed_ips:
            reason = "whitelisted_ip"
            return "ACCEPT", reason

        # Blocked IPs
        if src in self.blocked_ips or dst in self.blocked_ips:
            reason = "blocked_ip"
            return "DROP", reason

        # Protocol-specific checks
        if sc.haslayer(TCP) and self.block_tcp:
            t = sc.getlayer(TCP)
            sport = t.sport
            dport = t.dport
            if sport in self.blocked_ports or dport in self.blocked_ports:
                reason = f"blocked_port_tcp:{sport}->{dport}"
                return "DROP", reason
            # optional allow-ports whitelist
            if self.allow_ports and (sport not in self.allow_ports and dport not in self.allow_ports):
                # if allow_ports is defined, drop TCP not in allow list
                reason = f"tcp_not_in_allowlist:{sport}->{dport}"
                return ("ACCEPT", reason) if self.mode == "monitor" else ("DROP", reason)

        if sc.haslayer(UDP) and self.block_udp:
            u = sc.getlayer(UDP)
            sport = u.sport
            dport = u.dport
            if sport in self.blocked_ports or dport in self.blocked_ports:
                reason = f"blocked_port_udp:{sport}->{dport}"
                return "DROP", reason

        # default accept
        return "ACCEPT", "default_allow"

    def packet_callback(self, pkt):
        verdict, reason = self.decide_packet(pkt)
        info = self.packet_to_dict(pkt, verdict)
        info["reason"] = reason

        # Log decision
        if verdict == "DROP":
            self.logger.info(json.dumps({"action": "DROP", **info}))
            if self.mode == "enforce":
                pkt.drop()
                return
            else:
                # monitor mode: accept but log
                pkt.accept()
                return
        else:
            # ACCEPT
            self.logger.info(json.dumps({"action": "ACCEPT", **info}))
            pkt.accept()

    def start(self, queue_num=0):
        if self.running:
            return
        self.running = True
        self.logger.info(f"Starting PersonalFirewall in mode={self.mode} queue={queue_num}")
        try:
            self.nfqueue.bind(queue_num, self.packet_callback, 0)
            # Run loop
            self.nfqueue.run()
        except KeyboardInterrupt:
            self.logger.info("KeyboardInterrupt caught, stopping...")
        except Exception as e:
            self.logger.exception("Exception in NFQueue loop: %s", e)
        finally:
            self.stop()

    def stop(self):
        if not self.running:
            return
        try:
            self.nfqueue.unbind()
        except Exception:
            pass
        self.running = False
        self.logger.info("PersonalFirewall stopped.")


def main():
    pf = PersonalFirewall(CONFIG_PATH)

    def handle_sig(sig, frame):
        pf.logger.info(f"Signal {sig} received, stopping firewall")
        pf.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    try:
        pf.start(queue_num=0)
    except Exception as e:
        print("Error:", e)
        sys.exit(1)


if __name__ == "__main__":
    main()
