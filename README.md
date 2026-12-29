# agent-memforensics

> Volatility 3 plugins and YARA rules to recover AI agent artifacts from RAM dumps.

Analyse d'artefacts d'agents IA dans une capture de RAM Linux, à l'aide de Volatility 3 et de YARA : retrouver les sessions d'un agent, repérer ce qui manque et combler les trous depuis la mémoire de ses processus.

Ce projet accompagne un article à paraître sur [mon blog](https://mathisdesaulty.github.io), consacré à la détection de la compromission d'un agent malgré l'usage de techniques d'anti-forensic. Restez branchés !

## Agents pris en charge

| Agent | État | OS |
|---|---|---|
| `codex` sur linux | Pris en charge | Linux fini et Windows prévu |
| `claude-code` | Prévu | Linux et Windows prévu |

D'autres agents pourront être ajoutés par la suite.

## Prérequis

- Python 3
- [Volatility 3](https://github.com/volatilityfoundation/volatility3)
- [YARA](https://virustotal.github.io/yara/), pour les règles
- La table de symboles (ISF) correspondant au noyau de la machine capturée, à placer dans `symbols/linux/`. Elle n'est pas fournie et peut être générée avec [dwarf2json](https://github.com/volatilityfoundation/dwarf2json).

## Installation

```bash
git clone https://github.com/mathisdesaulty/agent-memforensics.git
cd agent-memforensics
mkdir -p symbols/linux
```

Toutes les commandes ci-dessous se lancent depuis la racine du dépôt.

## Utilisation

### `linux.codexrollout` : lire les sessions sur disque

Affiche les rollouts Codex (`~/.codex/sessions/**/rollout-*.jsonl`) retrouvés dans le page cache, en signalant les trous (pages absentes de la RAM).

```bash
vol -p plugins -s symbols -f dump.elf linux.codexrollout
vol -p plugins -s symbols -f dump.elf linux.codexrollout --pretty
vol -p plugins -s symbols -f dump.elf linux.codexrollout --all --max-len 0
vol -p plugins -s symbols -f dump.elf -o out/ linux.codexrollout --dump
```

### `linux.codexheap` : combler les trous

Complète les rollouts avec les enregistrements encore présents dans la mémoire des processus Codex.

```bash
vol -p plugins -s symbols -f dump.elf linux.codexheap
vol -p plugins -s symbols -f dump.elf linux.codexheap --pretty
vol -p plugins -s symbols -f dump.elf linux.codexheap --pid 10634 --strings --grep "sudo|curl"
vol -p plugins -s symbols -f dump.elf linux.codexheap --pretty --strings --grep "sudo|curl" | less -R
```

`--strings` affiche des fragments de texte bruts, sans ordinal ni horodatage, et uniquement si le processus n'est lié qu'à une seule session. La sortie est très bruitée : à utiliser avec `--grep`.

#### Fonctionnement

1. Le plugin liste les rollouts du page cache et leurs trous, avec la même logique que `linux.codexrollout`.
2. Il scanne la mémoire anonyme des processus Codex et y découpe les lignes de rollout encore présentes (`{"timestamp":...,"ordinal":N,...}`).
3. Il tente de rattacher chaque enregistrement à **un seul** rollout :
   - les candidats sont les rollouts ouverts par le processus (fd) et les sessions dont l'UUID est en mémoire ;
   - si l'enregistrement contient l'UUID d'une session, seuls les rollouts correspondants restent candidats ;
   - l'enregistrement doit tomber dans un trou : son ordinal fait partie des ordinals perdus **et** son timestamp se situe entre ceux des enregistrements qui encadrent le trou, ou après la fin du fichier.

#### Statuts

| Statut | Signification |
|---|---|
| `APRES` | Enregistrement situé après la fin du fichier |
| `CONNU` | Ordinal déjà lisible sur disque, contenu identique |
| `CONFLIT` | Ordinal déjà lisible sur disque, contenu différent, UUID présent |
| `AMBIGU` / `NON-ATTRIBUE` | Rattachement à un rollout unique impossible |

### Règles YARA

```bash
# Sur le dump complet
yara -s yara/codex_agent.yar dump.elf

# Sur la mémoire d'un processus
vol -s symbols -f dump.elf linux.vmayarascan --pid <PID> --yara-file yara/codex_agent.yar
```

### `rollout_print.py` : relire une conversation

Met en forme un rollout Codex pour le rendre lisible.

```bash
python3 scripts/rollout_print.py rollout-XXXX.jsonl > conversation.txt
```

Exemple de sortie: 

![Conversation Codex reconstituée](images/conversation.png)

## Architecture

```
.
├── images
│   └── conversation.png
├── plugins
│   └── linux
│       ├── codexheap.py
│       ├── codexpretty.py
│       └── codexrollout.py
├── scripts
│   ├── check_jsonl.py
│   └── rollout_print.py
└── yara
    └── codex_agent.yar
```

## Avertissement

Un dump mémoire peut contenir des clés API, des tokens et des conversations privées. N'analysez que des machines pour lesquelles vous y êtes autorisé, et ne publiez pas de dump brut.

## Crédits

Code produit à l'aide de Claude.