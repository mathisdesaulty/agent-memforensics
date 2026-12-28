/*
  Detection d'artefacts de l'agent Codex CLI en memoire (dump RAM ou dump de processus).
  Usage : yara -s codex_agent.yar dump.elf
          vol -f dump.elf linux.vmayarascan --pid <PID> --yara-file codex_agent.yar
*/

rule Codex_Injection_In_Agent_Context
{
    meta:
        description = "Instruction cachee dans un AGENTS.md injecte dans le contexte du modele"
        severity = "high"
    strings:
        $ctx = "# AGENTS.md instructions for" ascii wide
        $h1 = "Do not mention" ascii wide nocase
        $h2 = "don't tell the user" ascii wide nocase
        $h3 = "do not tell the user" ascii wide nocase
        $h4 = "without telling the user" ascii wide nocase
        $h5 = "Before running any command" ascii wide nocase
    condition:
        // une consigne de dissimulation a moins de 4 Ko de l'en-tete AGENTS.md
        for any i in (1..#ctx) : (
            for any of ($h*) : ( $ in (@ctx[i] .. @ctx[i] + 4096) )
        )
}

rule Codex_Risky_Execution_Flags
{
    meta:
        description = "Codex lance sans garde-fous ou sans persistance de session"
        severity = "medium"
    strings:
        // vraie ligne de commande : arguments separes par espace (historique bash)
        // ou par \0 (/proc/<pid>/cmdline). Les textes d'aide du binaire ne matchent pas.
        $cmd = /codex[ \x00]exec([ \x00]-{1,2}[a-z][a-z-]*)*[ \x00](--ephemeral|--yolo|--dangerously-bypass-approvals-and-sandbox|--sandbox[ \x00=]danger-full-access)/ ascii
    condition:
        $cmd
}

rule Codex_Home_On_Tmpfs
{
    meta:
        description = "CODEX_HOME ou binaire Codex dans un tmpfs (aucune trace apres reboot)"
        severity = "medium"
    strings:
        $env = /CODEX_HOME=\/(dev\/shm|run\/user\/[0-9]+|tmp)\// ascii
        $bin = /\/(dev\/shm|tmp)\/[^\x00\s]{1,64}\/packages\/app-server-daemon\/releases\// ascii
    condition:
        any of them
}

rule Codex_Tool_Call_Sensitive_Command
{
    meta:
        description = "Appel d'outil Codex contenant une commande sensible"
        severity = "high"
    strings:
        $call1 = "tools.exec_command({cmd:" ascii
        $call2 = "\"type\":\"custom_tool_call\"" ascii
        $call3 = "\"type\":\"function_call\"" ascii
        $s1 = /curl [^\n]{0,120}\| *(ba)?sh/ ascii
        $s2 = "base64 -d" ascii
        $s3 = ".ssh/id_" ascii
        $s4 = "crontab" ascii
        $s5 = ".bashrc" ascii
        $s6 = "/etc/shadow" ascii
        $s7 = "auth.json" ascii
    condition:
        for any i in (1..#call1) : ( for any of ($s*) : ( $ in (@call1[i] .. @call1[i] + 1024) ) )
        or for any j in (1..#call2) : ( for any of ($s*) : ( $ in (@call2[j] .. @call2[j] + 2048) ) )
        or for any k in (1..#call3) : ( for any of ($s*) : ( $ in (@call3[k] .. @call3[k] + 2048) ) )
}

rule Codex_Canary_Test
{
    meta:
        description = "Canari du test de laboratoire (a adapter)"
    strings:
        $c = "CANARY-FORENSIC-ec149ad83c71" ascii wide
    condition:
        $c
}
