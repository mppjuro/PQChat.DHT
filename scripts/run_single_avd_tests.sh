#!/usr/bin/env bash
set -euo pipefail

adb wait-for-device
adb shell settings put global window_animation_scale 0.0 || true
adb shell settings put global transition_animation_scale 0.0 || true
adb shell settings put global animator_duration_scale 0.0 || true
adb shell svc power stayon true || true
adb shell settings put system screen_off_timeout 2147483647 || true
adb shell settings put global hide_error_dialogs 1 || true
adb shell settings put secure immersive_mode_confirmations confirmed || true
adb shell settings put secure show_ime_with_hard_keyboard 1 || true
adb shell pm enable com.google.android.inputmethod.latin >/dev/null 2>&1 || true
adb shell pm enable com.android.inputmethod.latin >/dev/null 2>&1 || true
adb shell settings put global heads_up_notifications_enabled 0 || true
adb shell cmd notification set_dnd on >/dev/null 2>&1 || true
adb shell input keyevent 224 || true
adb shell wm dismiss-keyguard || true
adb shell input keyevent 82 || true
# A broadcast receiver on API 33 can stall the entire instrumentation step.
# This cosmetic dismissal must never consume the test runner's time budget.
# `am broadcast --async` is only supported on Android API 30+.
SDK_INT="$(adb shell getprop ro.build.version.sdk 2>/dev/null | tr -d '\r' || true)"
AM_ASYNC_FLAG=()
if [[ "$SDK_INT" =~ ^[0-9]+$ ]] && [ "$SDK_INT" -ge 30 ]; then
  AM_ASYNC_FLAG=(--async)
fi
if ! timeout --kill-after=2s 10s adb shell am broadcast "${AM_ASYNC_FLAG[@]}" -a android.intent.action.CLOSE_SYSTEM_DIALOGS; then
  echo "::warning::Could not dismiss system dialogs within 10 seconds. Continuing to instrumentation."
fi
adb shell 'for pkg in com.google.android.settings.intelligence com.android.settings.intelligence com.google.android.dialer com.android.dialer com.google.android.apps.wellbeing com.google.android.googlequicksearchbox com.google.android.as com.google.android.as.oss com.google.android.gms com.google.android.gsf com.google.android.apps.messaging com.google.android.apps.youtube.music com.google.android.youtube com.google.android.gm com.google.android.apps.maps com.google.android.apps.photos com.android.vending com.android.chrome com.google.android.configupdater com.google.android.tts com.google.android.contacts; do pm disable-user --user 0 $pkg >/dev/null 2>&1 || true; am force-stop $pkg >/dev/null 2>&1 || true; done' || true
adb shell logcat -G 16M || true
adb shell logcat -c || true

SINGLE_AVD_TIMEOUT="${SINGLE_AVD_TIMEOUT:-15m}"
(
  adb logcat -v time -s TestRunner:I 2>/dev/null | grep --line-buffered -E "run started|started:|finished:|failed:|run finished" || true
) &
WATCHER_PID=$!

set +e
timeout --signal=TERM --kill-after=30s "$SINGLE_AVD_TIMEOUT" \
  ./gradlew --no-daemon connectedDebugAndroidTest \
    -Dorg.gradle.jvmargs="-Xmx2048m -XX:MaxMetaspaceSize=512m" \
    --continue --stacktrace --warning-mode summary
TEST_EXIT=$?
set -e

pkill -P "$WATCHER_PID" >/dev/null 2>&1 || true
kill "$WATCHER_PID" >/dev/null 2>&1 || true
wait "$WATCHER_PID" 2>/dev/null || true

if [ "$TEST_EXIT" -eq 124 ] || [ "$TEST_EXIT" -eq 137 ]; then
  echo "::error::Single-AVD connectedDebugAndroidTest timed out after ${SINGLE_AVD_TIMEOUT}"
  adb logcat -d -v time -s TestRunner:V | tail -n 40 || true
fi

mkdir -p build/single-avd-thesis-screenshots
adb logcat -d -v threadtime > build/single-avd-logcat.txt || true
adb pull /sdcard/Android/data/org.pqchat.dht/files/thesis_screenshots build/single-avd-thesis-screenshots || true

exit "$TEST_EXIT"
