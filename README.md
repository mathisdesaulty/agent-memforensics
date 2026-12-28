# agent-memforensics

Ce projet existe pour appuyer un post qui sortira bientôt sur [mon blog](https://mathisdesaulty.github.io) sur la detection de compromission d'agent malgré de l'anti-forensic. Restez branchés !

Ce code à été produit à l'aide de Claude.

## Abstract 

AI Agent artefacts in RAM for volatility3

## Description 

Analyse d'artefacts d'agent IA dans une capture de RAM à l'aide de volatility et yara. 

## Suite du projet

Ce projet ne concerne aujourd'hui **que `codex`**, mais sera ajouté à l'avenir `claude-code` et d'autres si cela est interessant. 

## Architecture

```
.
├── plugins
│   └── linux
│       ├── codexheap.py
│       ├── codexpretty.py
│       ├── codexrollout.py
│       └── __pycache__
│           └── ...
├── scripts
│   ├── check_jsonl.py
│   └── rollout_print.py
└── yara
    └── codex_agent.yar
```

## Utilisation 

### Volatility plugins

#### linux.codexrollout.CodexRollout 
Affiche les rollouts Codex (`~/.codex/sessions/**/rollout-*.jsonl`)
retrouves dans le page cache, en signalant les trous (pages absentes de la RAM).
```bash
vol -p plugins -s symbols -f dump.elf linux.codexrollout
vol -p plugins -s symbols -f dump.elf linux.codexrollout --all --max-len 0
vol -p plugins -s symbols -f dump.elf -o out/ linux.codexrollout --dump
vol -p plugins -s symbols -f dump.elf linux.codexrollout --pretty
```

#### linux.codexheap.CodexHeap 
Comble les trous des rollouts Codex avec la memoire des processus codex.

1. Liste les rollouts du page cache (meme logique que linux.codexrollout) et leurs trous.
2. Scanne la memoire anonyme des processus codex et y decoupe les lignes de rollout
   ({"timestamp":...,"ordinal":N,...}) encore presentes.
3. Rattache chaque enregistrement a UN rollout, sinon il est marque AMBIGU / NON-ATTRIBUE :
   - candidats = rollouts ouverts par le processus (fd) + sessions dont l'UUID est en memoire
   - si l'enregistrement contient l'UUID d'une session, seuls ces rollouts restent candidats
   - il doit tomber dans un trou : ordinal dans les ordinals perdus ET timestamp entre ceux
     des enregistrements qui encadrent le trou (ou apres la fin du fichier : APRES)
   - si l'ordinal est deja lisible sur disque : CONNU (identique) ou CONFLIT (differe, UUID present)
4. --strings : fragments de texte bruts (sans ordinal ni horodatage), uniquement si le processus
   n'est lie qu'a une seule session. Tres bruite : a utiliser avec --grep.

```bash
vol -p plugins -s symbols -f dump.elf linux.codexheap
vol -p plugins -s symbols -f dump.elf linux.codexheap --pid 10634 --strings --grep "sudo|curl"
vol -p plugins -s symbols -f dump.elf linux.codexheap --pretty
vol -p plugins -s symbols -f dump.elf linux.codexheap --pretty --strings --grep "sudo|curl" | less -R
```

### Scripts

#### rollout_print.py

Affichage de la conversation 

```bash
python3 rollout_print.py rollout-XXXX-XX-XXTXX-XX-XX-XXXX.jsonl > output
```


### Règles yara

```bash
yara -s codex_agent.yar dump.elf
vol -f dump.elf linux.vmayarascan --pid <PID> --yara-file codex_agent.yar
```

