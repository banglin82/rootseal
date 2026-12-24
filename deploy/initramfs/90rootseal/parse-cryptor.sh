#!/bin/bash
# Parse rootseal kernel command line parameters

# Check for rootseal.server parameter
if getargbool 0 rd.rootseal || getarg rootseal.server >/dev/null; then
    CRYPTOR_SERVER=$(getarg rootseal.server)
    CRYPTOR_DEVICE=$(getarg rootseal.device)
    CRYPTOR_TIMEOUT=$(getarg rootseal.timeout)
    
    # Require explicit server — no default fallback
    if [ -z "$CRYPTOR_SERVER" ]; then
        warn "rootseal.server not set — cannot proceed with network unlock"
        return
    fi
    [ -z "$CRYPTOR_TIMEOUT" ] && CRYPTOR_TIMEOUT="300"
    
    # Export for use in unlock script
    {
        printf 'CRYPTOR_SERVER=%s\n' "$CRYPTOR_SERVER"
        printf 'CRYPTOR_DEVICE=%s\n' "$CRYPTOR_DEVICE"
        printf 'CRYPTOR_TIMEOUT=%s\n' "$CRYPTOR_TIMEOUT"
    } >> /run/rootseal.env
    
    info "Cryptor network unlock enabled for server: $CRYPTOR_SERVER"
fi
