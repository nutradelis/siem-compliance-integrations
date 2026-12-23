#!/bin/sh
# VMware ESXi: send logs to the SIEM and open the syslog firewall ruleset
esxcli system syslog config set --loghost='udp://192.0.2.10:514'
esxcli network firewall ruleset set --ruleset-id=syslog --enabled=true
esxcli system syslog reload
