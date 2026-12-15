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
adb shell cmd notification set_dnd on || true
adb shell input keyevent 224 || true
adb shell wm dismiss-keyguard || true
adb shell input keyevent 82 || true
adb shell am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS || true
adb shell 'for pkg in com.google.android.settings.intelligence com.android.settings.intelligence com.google.android.dialer com.android.dialer com.google.android.apps.wellbeing com.google.android.googlequicksearchbox com.google.android.as com.google.android.as.oss com.google.android.gms com.google.android.gsf com.google.android.apps.messaging com.google.android.apps.youtube.music com.google.android.youtube com.google.android.gm com.google.android.apps.maps com.google.android.apps.photos com.android.vending com.android.chrome com.google.android.configupdater com.google.android.tts com.google.android.contacts; do pm disable-user --user 0 $pkg >/dev/null 2>&1 || true; am force-stop $pkg >/dev/null 2>&1 || true; done' || true
adb shell logcat -G 16M || true
adb shell logcat -c || true

set +e
./gradlew connectedDebugAndroidTest --continue --stacktrace --warning-mode summary
TEST_EXIT=$?
set -e

mkdir -p build/single-avd-thesis-screenshots
adb logcat -d -v threadtime > build/single-avd-logcat.txt || true
adb pull /sdcard/Android/data/org.pqchat.dht/files/thesis_screenshots build/single-avd-thesis-screenshots || true

exit "$TEST_EXIT"
