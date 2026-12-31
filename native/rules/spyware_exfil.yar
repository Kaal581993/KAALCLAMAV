/* SPDX-License-Identifier: GPL-2.0-or-later */
/* KAALCLAMAV Default Rules: Spyware, Keylogger, Mic/Screen Capture & Exfiltration */

rule Kaal_Spyware_Linux_Input_Capture {
    meta:
        category = "spyware"
        severity = "review"
        description = "Detects raw evdev/uinput or X11 keystroke/input capture tooling"
    strings:
        $k1 = "/dev/input/event" nocase
        $k2 = "/dev/uinput" nocase
        $k3 = "XRecordEnableContext" nocase
        $k4 = "pynput.keyboard" nocase
    condition:
        any of them
}

rule Kaal_Spyware_Archive_Exfil_Staging {
    meta:
        category = "spyware"
        severity = "review"
        description = "Detects staged archive exfiltration commands targeting user profiles"
    strings:
        $e1 = "tar -czf /tmp/" nocase
        $e2 = "tar -czf /dev/shm/" nocase
        $e3 = "curl -F file=@" nocase
        $e4 = "pw-record" nocase
        $e5 = "parecord" nocase
    condition:
        2 of them
}
