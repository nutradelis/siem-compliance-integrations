#!/bin/sh
# SSH logins of the last 24 hours
journalctl _COMM=sshd --since "24 hours ago" | grep -E "Accepted|Failed"
# Commands run with sudo
journalctl _COMM=sudo --since "24 hours ago"
# root sessions
last root | head
