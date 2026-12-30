# agent-memforensics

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
