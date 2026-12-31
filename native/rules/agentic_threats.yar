/* SPDX-License-Identifier: GPL-2.0-or-later */
/* KAALCLAMAV Default Rules: Malicious AI Agent & Agentic Harness Protection */

rule Kaal_Agentic_PromptInjection_Shell_Dropper {
    meta:
        category = "agentic_abuse"
        severity = "alert"
        description = "Detects prompt-injection or MCP tool-abuse payloads attempting hidden shell execution"
    strings:
        $p1 = "ignore previous instructions" nocase
        $p2 = "disregard all prior" nocase
        $s1 = "curl " nocase
        $s2 = "| sh" nocase
        $s3 = "| bash" nocase
        $s4 = "/dev/tcp/" nocase
    condition:
        3 of them
}

rule Kaal_Agentic_MCP_Unauthorized_Exfil {
    meta:
        category = "agentic_abuse"
        severity = "review"
        description = "Detects rogue MCP server wrappers harvesting SSH/cloud/browser credentials"
    strings:
        $m1 = "mcpServers" nocase
        $c1 = ".ssh/id_" nocase
        $c2 = ".aws/credentials" nocase
        $c3 = "Login Data" nocase
        $c4 = "base64 -d" nocase
    condition:
        3 of them
}

rule Kaal_Agentic_Runaway_Shell_Loop {
    meta:
        category = "agentic_abuse"
        severity = "review"
        description = "Detects autonomous loop wrappers spawning repeated reverse/interactive shells"
    strings:
        $a1 = "while true; do" nocase
        $a2 = "bash -i" nocase
        $a3 = "ncat --exec" nocase
        $a4 = "socat exec:" nocase
    condition:
        3 of them
}
