# Mini-SOC Cloud

Détection et réponse aux menaces dans un environnement cloud, à l'aide de
**Wazuh** (SIEM), **LocalStack** (AWS émulé) et de journaux **CloudTrail**.

> Projet académique — EMSI Rabat, Cybersécurité et Réseaux (2026-2027).

---

## Objectif

Construire un petit SOC (Security Operations Center) capable de :

1. **Surveiller** un environnement cloud (journaux CloudTrail) ;
2. **Détecter** des attaques grâce à 16 règles liées à MITRE ATT&CK ;
3. **Répondre** automatiquement (désactivation d'une clé compromise).

## Architecture

```
Machine virtuelle Ubuntu (VMware)
├─ LocalStack        → faux AWS local (IAM, S3)
├─ Journaux CloudTrail (synthétiques) → fournis à Wazuh
├─ Wazuh (SIEM)      → manager + indexer + dashboard + agent
└─ Script Python     → riposte (désactive la clé volée)
```

## Composants

| Outil | Rôle |
|-------|------|
| VMware / Ubuntu 24.04 | Machine virtuelle hôte |
| Docker / Docker Compose | Exécute Wazuh et LocalStack |
| Wazuh 4.14 | SIEM : collecte, règles, alertes |
| LocalStack 4.14 | Émulation d'AWS (IAM, S3) |
| AWS CLI / boto3 | Commandes AWS et riposte |

## Contenu du dépôt

- `rules/local_rules.xml` — les 16 règles de détection (MITRE ATT&CK)
- `src/feed_cloudtrail.py` — convertit les journaux CloudTrail au format Wazuh
- `response/disable_key.py` — riposte : désactive une clé d'accès compromise
- `data/attaque_cloudtrail.json` — la chaîne d'attaque (journaux synthétiques)
- `minisoc-lab.sh` — script d'orchestration du laboratoire
- `terraform/` — infrastructure as code (optionnel)

## Utilisation

```bash
# 1. Démarrer Wazuh
cd ~/wazuh-docker/single-node && docker compose up -d

# 2. Charger les règles
./minisoc-lab.sh setup

# 3. Rejouer la chaîne d'attaque -> Wazuh détecte
./minisoc-lab.sh feed

# 4. (LocalStack) attaque réelle + riposte
./minisoc-lab.sh infra
./minisoc-lab.sh attack A1
./minisoc-lab.sh respond
```

## La chaîne d'attaque détectée

1. Connexion sans MFA (accès initial)
2. Accès refusés en rafale (reconnaissance)
3. AttachUserPolicy — droits administrateur (escalade de privilèges)
4. CreateAccessKey — clé pirate (persistance)
5. DeleteBucket (destruction de données)
6. StopLogging — arrêt de la journalisation (évasion de défense)

**Résultat :** 13 alertes levées, dont 3 critiques, couvrant 6 techniques MITRE ATT&CK.

## Auteur

Mouna EL MOKHTARI — EMSI Rabat.
