#!/bin/sh
# Starts the display, the accessibility bus and Orca, then runs the scenario, which starts Chromium.
export DISPLAY=:99
# The speech service speaks to a sound device that throws the sound away.
sh /work/audio.sh
export GTK_MODULES=gail:atk-bridge
export NO_AT_BRIDGE=0
export ACCESSIBILITY_ENABLED=1
Xvfb :99 -screen 0 1400x1100x24 >/dev/null 2>&1 &
sleep 2
eval "$(dbus-launch --sh-syntax)"
openbox >/dev/null 2>&1 &
/usr/libexec/at-spi-bus-launcher --launch-immediately >/dev/null 2>&1 &
sleep 2
dbus-send --session --dest=org.a11y.Bus --print-reply /org/a11y/bus org.freedesktop.DBus.Properties.Set \
    string:org.a11y.Status string:IsEnabled variant:boolean:true >/dev/null 2>&1
# No braille display exists here: Orca would wait for one until its watchdog ends it.
orca --disable braille --debug-file=/out/orca-debug.log >/out/orca-stdout.log 2>&1 &
sleep 6
# The scenario starts Chromium itself: it holds the two ends of the pipe that drives the browser.
python3 -B /work/scenario.py "$@"
status=$?
import -window root /out/final.png 2>/dev/null
exit $status
