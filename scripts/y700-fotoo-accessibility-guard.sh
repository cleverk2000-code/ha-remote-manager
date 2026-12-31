#!/bin/sh
# Source into an authorized, short-lived Y700 deployment/diagnostic shell.
# Caller must supply sh_y() (ADB shell bound to the verified device) and
# Y700_EXPECTED_SERIAL. Never use after a user's intentional permission change.
# Capture before force-stop/reinstall; restore in the existing EXIT cleanup AND
# explicitly before reporting success. No other service or role is modified.

FOTOO_COMPONENT=local.y700.googlevoice/local.y700.sensevoice.FotooDateService
_fotoo_identity() {
    [ -n "${Y700_EXPECTED_SERIAL:-}" ] &&
    [ "$(sh_y getprop ro.serialno | tr -d '\r\n')" = "$Y700_EXPECTED_SERIAL" ] &&
    [ "$(sh_y getprop ro.product.model | tr -d '\r\n')" = TB320FC ] &&
    [ "$(sh_y am get-current-user | tr -d '\r\n')" = 0 ]
}
_fotoo_services() {
    sh_y "settings --user 0 get secure enabled_accessibility_services" | tr -d '\r\n'
}
_fotoo_global() {
    sh_y "settings --user 0 get secure accessibility_enabled" | tr -d '\r\n'
}
_fotoo_valid() {
    case "$1" in *[!A-Za-z0-9_.:/]*) return 1;; *) return 0;; esac
}
_fotoo_declared() {
    sh_y "dumpsys package local.y700.googlevoice" | grep -q 'local.y700.sensevoice.FotooDateService'
}
fotoo_guard_begin() {
    _fotoo_identity || return 1
    _fotoo_before=$(_fotoo_services)
    _fotoo_was_enabled=0
    case ":$_fotoo_before:" in *":$FOTOO_COMPONENT:"*) _fotoo_was_enabled=1;; esac
    _fotoo_before_global=$(_fotoo_global)
    [ "$_fotoo_was_enabled" = 0 ] || _fotoo_declared || return 1
    _fotoo_guard_armed=1
}
fotoo_guard_restore() {
    [ "${_fotoo_guard_armed:-0}" = 1 ] || return 1
    _fotoo_identity || return 1
    # A service disabled before our operation must remain disabled; never
    # grant a new permission automatically.
    [ "$_fotoo_was_enabled" = 1 ] || return 0
    _fotoo_declared || return 1
    _fotoo_current=$(_fotoo_services)
    case "$_fotoo_current" in null|'') _fotoo_list="";; *) _fotoo_list=$_fotoo_current;; esac
    _fotoo_valid "$_fotoo_list" || return 1
    case ":$_fotoo_list:" in
        *":$FOTOO_COMPONENT:"*) ;;
        *) _fotoo_new="${_fotoo_list:+$_fotoo_list:}$FOTOO_COMPONENT"
           [ "$(_fotoo_services)" = "$_fotoo_current" ] || return 1
           sh_y "settings --user 0 put secure enabled_accessibility_services '$_fotoo_new'" >/dev/null || return 1 ;;
    esac
    if [ "$_fotoo_before_global" = 1 ] && [ "$(_fotoo_global)" != 1 ]; then
        sh_y "settings --user 0 put secure accessibility_enabled 1" >/dev/null || return 1
    fi
    case ":$(_fotoo_services):" in *":$FOTOO_COMPONENT:"*) ;; *) return 1;; esac
    # Confirm the system is using the actual service, not only the settings bit.
    if [ "$_fotoo_before_global" = 1 ]; then
        [ "$(_fotoo_global)" = 1 ] || return 1
        _fotoo_count=0
        while [ "$_fotoo_count" -lt 10 ]; do
            if sh_y "dumpsys accessibility" | grep -q 'FotooDateService' &&
               sh_y "dumpsys activity services local.y700.googlevoice" | grep -q 'FotooDateService'; then
                printf '%s\n' FOTOO_ACCESSIBILITY_RESTORED_AND_ACTIVE
                return 0
            fi
            _fotoo_count=$((_fotoo_count + 1))
            sleep 1
        done
        return 1
    fi
}
