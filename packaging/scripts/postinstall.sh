#!/bin/sh
set -e
if [ "$1" -eq 1 ] && command -v systemctl >/dev/null 2>&1; then
    systemctl preset rootseal-agent.service >/dev/null 2>&1 || :
fi
