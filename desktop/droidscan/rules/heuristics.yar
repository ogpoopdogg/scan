/*
  droidscan heuristic rules.
  Note: Java int constants (e.g. TYPE_APPLICATION_OVERLAY) are inlined by the
  compiler and never appear in dex, so rules match method names and string
  constant VALUES instead.
  These are ORIGINAL, deliberately generic patterns, not family signatures.
  A match means "look closer", not "this is malware". Rules named ioc_* are
  high-confidence; everything else is a heuristic.
*/

rule ioc_eicar_test_file
{
    meta:
        description = "EICAR anti-malware test string (used to prove scanning works)"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule heur_accessibility_remote_control
{
    meta:
        description = "Accessibility service that performs gestures plus screen capture or overlay: the remote-control pattern used by 2026 banking trojans"
    strings:
        $a1 = "dispatchGesture"
        $a2 = "performGlobalAction"
        $c1 = "createVirtualDisplay"
        $c2 = "MediaProjection"
        $o1 = "canDrawOverlays"
        $o2 = "android.settings.action.MANAGE_OVERLAY_PERMISSION"
    condition:
        uint32(0) == 0x0a786564 and 1 of ($a*) and 1 of ($c*) and 1 of ($o*)
}

rule heur_sms_interception
{
    meta:
        description = "Code that reads incoming SMS and hides it (abortBroadcast) or sends it to a Telegram bot: OTP theft pattern"
    strings:
        $r = "android.provider.Telephony.SMS_RECEIVED"
        $p = "getMessageBody"
        $h1 = "abortBroadcast"
        $h2 = "api.telegram.org"
    condition:
        uint32(0) == 0x0a786564 and $r and $p and 1 of ($h*)
}

rule heur_hide_launcher_icon
{
    meta:
        description = "App disables its own launcher component at runtime (common stalkerware trick)"
    strings:
        $s1 = "setComponentEnabledSetting"
        $s3 = "android.intent.category.LAUNCHER"
    condition:
        uint32(0) == 0x0a786564 and all of them
}

rule heur_dynamic_code_from_storage
{
    meta:
        description = "Loads extra code at runtime from a downloaded or decrypted file (dropper pattern)"
    strings:
        $l1 = "dalvik/system/DexClassLoader"
        $l2 = "dalvik/system/InMemoryDexClassLoader"
        $d1 = "javax/crypto/Cipher"
        $d2 = "java/net/HttpURLConnection"
    condition:
        uint32(0) == 0x0a786564 and 1 of ($l*) and all of ($d*)
}

rule heur_root_exploit_strings
{
    meta:
        description = "Native library or dex referencing su paths and SELinux switching (root kit / exploit tooling)"
    strings:
        $su1 = "/system/xbin/su"
        $su2 = "/system/bin/su"
        $se = "setenforce 0"
    condition:
        1 of ($su*) and $se
}
