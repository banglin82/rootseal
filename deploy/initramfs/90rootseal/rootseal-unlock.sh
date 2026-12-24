#!/bin/bash
# Cryptor network unlock script for initramfs

type info >/dev/null 2>&1 || . /lib/dracut-lib.sh

# Parsed rather than sourced: the values come from the kernel command line.
if [ -f /run/rootseal.env ]; then
    while IFS='=' read -r key value; do
        case "$key" in
            CRYPTOR_SERVER) CRYPTOR_SERVER="$value" ;;
            CRYPTOR_DEVICE) CRYPTOR_DEVICE="$value" ;;
            CRYPTOR_TIMEOUT) CRYPTOR_TIMEOUT="$value" ;;
        esac
    done < /run/rootseal.env
fi

if [ -n "$CRYPTOR_SERVER" ]; then
    info "Starting rootseal network unlock..."
    
    # Wait for network
    wait_for_if_up
    
    tpm_args=""
    [ -f /etc/rootseal/ak.blob ] && tpm_args="--tpm"

    # Attempt unlock with timeout
    if timeout "${CRYPTOR_TIMEOUT:-300}" /usr/bin/rootseal unlock \
        --server="$CRYPTOR_SERVER" \
        --device="$CRYPTOR_DEVICE" \
        ${tpm_args}; then
        info "Cryptor network unlock successful"
    else
        warn "Cryptor network unlock failed, falling back to manual unlock"
    fi
fi
