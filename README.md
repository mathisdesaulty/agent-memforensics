# agent-memforensics

**Français** | [English](#english)

Retrouver l'activité d'un agent IA (prompts, réponses, commandes, fichiers modifiés) dans un dump de RAM, même quand il n'y a plus rien sur le disque.

Plugins Volatility 3 et règles YARA, pour **Codex CLI sous Linux**. Testé sur Codex 0.175.0 à 0.180.0, Debian 13. `claude-code` et Windows sont prévus.

L'article qui va avec : à paraître sur [mon blog](https://mathisdesaulty.github.io).

![Conversation Codex reconstituée](images/conversation.png)

## Installation

Il faut Python 3 et [Volatility 3](https://github.com/volatilityfoundation/volatility3).

```bash
git clone https://github.com/mathisdesaulty/agent-memforensics.git
cd agent-memforensics
mkdir -p symbols/linux
```

Placez dans `symbols/linux/` la table de symboles du noyau capturé, à générer avec [dwarf2json](https://github.com/volatilityfoundation/dwarf2json).

## Quel plugin utiliser ?

| Situation | Plugin |
|---|---|
| La session a été enregistrée (rollout) | `linux.codexrollout` |
| Le rollout a des trous et Codex tourne encore | `linux.codexheap` |
| Pas de rollout : supprimé ou `--ephemeral` | `linux.codexlive` |
| Codex est fermé | `linux.codexrollout`, puis `linux.codexlive --physical` |

## Utilisation

```bash
# Lire les rollouts présents dans le page cache
vol -p plugins -s symbols -f dump.elf linux.codexrollout --pretty

# Les extraire dans out/
mkdir -p out
vol -p plugins -s symbols -f dump.elf -o out linux.codexrollout --dump

# Combler les trous avec la mémoire de Codex
vol -p plugins -s symbols -f dump.elf linux.codexheap --pretty

# Sans rollout, Codex ouvert
vol -p plugins -s symbols -f dump.elf linux.codexlive --pretty

# Sans rollout, Codex fermé : cherche dans toute la RAM
vol -p plugins -s symbols -f dump.elf linux.codexlive --physical --pretty
```

`--pretty` affiche les textes en entier. Sans `--pretty`, le tableau les coupe et indique le nombre de caractères cachés, par exemple `... (+750)` : ajoutez `--max-len 0` pour tout voir. Pour raccourcir la sortie de `--pretty`, utilisez `--max-len N` avec `codexlive` et `--truncate N` avec les deux autres plugins.

Ajoutez `-h` après le nom d'un plugin pour voir toutes ses options.

### Lire la sortie de `codexlive`

Chaque commande a un niveau de preuve, du plus fort au plus faible :

| Preuve | Signification |
|---|---|
| `RESULTAT` | Le résultat de l'outil est en mémoire |
| `SHELL` | La commande a été donnée au shell, résultat non retrouvé |
| `REPONDUE` | Le script qui la contient a répondu |
| `TRANSMISE` | Envoyée à l'outil, sans résultat retrouvé |
| `DEMANDEE` | Écrite par le modèle, exécution non prouvée |

Le contenu d'`AGENTS.md` reçu par l'agent apparaît sous le type `INSTRUCTIONS`.

### Règles YARA

Avec [YARA](https://virustotal.github.io/yara/), pour repérer une injection dans `AGENTS.md`, des options risquées ou des commandes sensibles :

```bash
yara -s yara/codex_agent.yar dump.elf
```

## Limites

- La récupération est souvent partielle, surtout sur les longues sessions.
- `--physical` peut mélanger plusieurs sessions : vérifiez les heures (en UTC).
- Une mise à jour de Codex peut changer le format et casser les plugins.

## Avertissement

**Les secrets ne sont pas masqués.** Un dump et les sorties des plugins peuvent contenir des clés API, des tokens et des conversations privées : relisez-les avant de les partager. N'analysez que des machines pour lesquelles vous avez une autorisation.

## Crédits

Code produit à l'aide de Claude.

---

## English

Recover an AI agent's activity (prompts, replies, commands, modified files) from a RAM dump, even when nothing is left on disk.

Volatility 3 plugins and YARA rules for **Codex CLI on Linux**. Tested on Codex 0.175.0 to 0.180.0, Debian 13. `claude-code` and Windows support are planned.

The companion article (in French) is coming soon on [my blog](https://mathisdesaulty.github.io).

### Setup

You need Python 3 and [Volatility 3](https://github.com/volatilityfoundation/volatility3).

```bash
git clone https://github.com/mathisdesaulty/agent-memforensics.git
cd agent-memforensics
mkdir -p symbols/linux
```

Put the symbol table of the captured kernel in `symbols/linux/`. You can generate it with [dwarf2json](https://github.com/volatilityfoundation/dwarf2json).

### Which plugin should I use?

| Situation | Plugin |
|---|---|
| The session was recorded (rollout file) | `linux.codexrollout` |
| The rollout has gaps and Codex is still running | `linux.codexheap` |
| No rollout: deleted or `--ephemeral` | `linux.codexlive` |
| Codex is closed | `linux.codexrollout`, then `linux.codexlive --physical` |

### Usage

```bash
# Read the rollouts found in the page cache
vol -p plugins -s symbols -f dump.elf linux.codexrollout --pretty

# Extract them to out/
mkdir -p out
vol -p plugins -s symbols -f dump.elf -o out linux.codexrollout --dump

# Fill the gaps from Codex's memory
vol -p plugins -s symbols -f dump.elf linux.codexheap --pretty

# No rollout, Codex still running
vol -p plugins -s symbols -f dump.elf linux.codexlive --pretty

# No rollout, Codex closed: search all of the RAM
vol -p plugins -s symbols -f dump.elf linux.codexlive --physical --pretty
```

`--pretty` shows the full text. Without `--pretty`, the table cuts long text and shows how many characters are hidden, e.g. `... (+750)`: add `--max-len 0` to see everything. To shorten `--pretty` output, use `--max-len N` with `codexlive` and `--truncate N` with the other two plugins.

Add `-h` after a plugin name to see all its options.

#### Reading `codexlive` output

Plugin output is in French. Each command has a level of evidence, from strongest to weakest:

| Evidence | Meaning |
|---|---|
| `RESULTAT` (result) | The tool's result is in memory |
| `SHELL` | The command was passed to the shell, result not found |
| `REPONDUE` (answered) | The script containing it returned a response |
| `TRANSMISE` (sent) | Sent to the tool, no result found |
| `DEMANDEE` (requested) | Written by the model, execution not proven |

The `AGENTS.md` content received by the agent is shown with the type `INSTRUCTIONS`.

#### YARA rules

With [YARA](https://virustotal.github.io/yara/), to spot an injection in `AGENTS.md`, risky options or sensitive commands:

```bash
yara -s yara/codex_agent.yar dump.elf
```

### Limitations

- Recovery is often partial, especially for long sessions.
- `--physical` can mix several sessions: check the timestamps (UTC).
- A Codex update may change the format and break the plugins.

### Warning

**Secrets are not masked.** Dumps and plugin output may contain API keys, tokens and private conversations: review them before sharing. Only analyze machines you are authorized to examine.

### Credits

Code written with the help of Claude.
