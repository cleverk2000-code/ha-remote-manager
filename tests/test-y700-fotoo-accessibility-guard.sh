#!/bin/sh
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT HUP INT TERM
Y700_EXPECTED_SERIAL=test-device
. "$(dirname "$0")/../scripts/y700-fotoo-accessibility-guard.sh"
other=com.example/com.example.Access
printf '%s' test-device > "$dir/serial"
printf '%s' yes > "$dir/declared"
sh_y() {
    case "$*" in
        "getprop ro.serialno") cat "$dir/serial";;
        "getprop ro.product.model") printf '%s\n' TB320FC;;
        "am get-current-user") printf '%s\n' 0;;
        "settings --user 0 get secure enabled_accessibility_services") cat "$dir/services";;
        "settings --user 0 get secure accessibility_enabled") cat "$dir/global";;
        "settings --user 0 put secure enabled_accessibility_services "*)
            val=${*#settings --user 0 put secure enabled_accessibility_services }
            val=${val#\'}; val=${val%\'}
            printf '%s' "$val" > "$dir/services"
            printf '%s\n' service >> "$dir/writes";;
        "settings --user 0 put secure accessibility_enabled 1")
            printf 1 > "$dir/global"; printf '%s\n' global >> "$dir/writes";;
        "dumpsys package local.y700.googlevoice")
            [ "$(cat "$dir/declared")" = yes ] && printf '%s\n' "$FOTOO_COMPONENT";;
        "dumpsys accessibility"|"dumpsys activity services local.y700.googlevoice")
            grep -q FotooDateService "$dir/services" && printf '%s\n' "$FOTOO_COMPONENT";;
        *) return 9;;
    esac
}
reset() {
    printf '%s' "$1" > "$dir/services"; printf '%s' "$2" > "$dir/global"; : > "$dir/writes"
    _fotoo_guard_armed=0
}
# Authorized previously enabled service removed by force-stop.
reset "$other:$FOTOO_COMPONENT" 1
fotoo_guard_begin
printf '%s' "$other" > "$dir/services"; printf 0 > "$dir/global"
fotoo_guard_restore
[ "$(cat "$dir/services")" = "$other:$FOTOO_COMPONENT" ]
[ "$(cat "$dir/global")" = 1 ]
[ "$(wc -l < "$dir/writes" | tr -d ' ')" = 2 ]
fotoo_guard_restore
[ "$(wc -l < "$dir/writes" | tr -d ' ')" = 2 ]
# User had not enabled Fotoo: no grant.
reset "$other" 1
fotoo_guard_begin
fotoo_guard_restore
[ ! -s "$dir/writes" ]
# The wrong device and missing service are blockers.
reset "$FOTOO_COMPONENT" 1
printf '%s' wrong > "$dir/serial"
if fotoo_guard_begin; then exit 1; fi
printf '%s' test-device > "$dir/serial"
fotoo_guard_begin
printf '%s' null > "$dir/services"; printf '%s' no > "$dir/declared"
if fotoo_guard_restore; then exit 1; fi
[ ! -s "$dir/writes" ]
# Global accessibility deliberately disabled prior to test stays off.
printf '%s' yes > "$dir/declared"
reset "$FOTOO_COMPONENT" 0
fotoo_guard_begin
printf '%s' null > "$dir/services"
fotoo_guard_restore
[ "$(cat "$dir/global")" = 0 ]
[ "$(cat "$dir/services")" = "$FOTOO_COMPONENT" ]
[ "$(wc -l < "$dir/writes" | tr -d ' ')" = 1 ]
echo GUARD_TESTS_PASSED
