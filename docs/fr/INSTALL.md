# Installation

La référence d'installation complète : tous les chemins d'entrée supportés,
comment vérifier que ça a marché, comment mettre à jour, et comment désinstaller.

L'« Installation en 5 minutes » du README est le chemin rapide uniquement. Il
n'est délibérément **pas** complet : il fait tourner un laptop et s'arrête là.
C'est cette page qui couvre le reste.

| Vous voulez | Allez à |
|---|---|
| Une commande sur un laptop | [Install rapide](#install-rapide-une-commande) |
| Séparer un processus IA local de l'autorité de récupération | [`AI-INSTALL-GUIDE.md`](AI-INSTALL-GUIDE.md) |
| Choisir le runtime et la taille | [Contrôle total](#contrôle-total-power-user) |
| Le natif, détail par OS | [`INSTALL-NATIVE.md`](INSTALL-NATIVE.md) |
| Premier secret, premier unseal | [`QUICKSTART.md`](QUICKSTART.md) |
| Niveaux de support par plateforme | [`COMPATIBILITY.md`](COMPATIBILITY.md) |
| Durcissement production | [`DEPLOYMENT.md`](DEPLOYMENT.md) |

Deux portes d'entrée. Choisissez selon le contrôle voulu.

```mermaid
flowchart TD
    Q{"Juste le faire tourner<br/>sur un laptop ?"}
    Q -->|Oui| QUICK["Install rapide (une commande)"]
    Q -->|"Non, je gère de l'infra"| POWER["Contrôle total : install.sh"]
    QUICK --> QC{"Docker/Podman<br/>disponible ?"}
    QC -->|Oui| QCC["quickstart-laptop.sh<br/>(conteneur)"]
    QC -->|"Non / pas envie"| QCN["quickstart-laptop-native.sh<br/>(natif, Linux/WSL2)"]
    POWER --> PM["--mode auto|docker|user|system<br/>--tier home|smb|heavy|super-heavy"]
```

## Install rapide (une commande)

Setup laptop/perso avec défauts sûrs (bind localhost, tier `home`, une question
au maximum). Les deux variantes installent le vault, mintent une clé d'accès MCP
scopée pour votre assistant IA, et impriment un bloc de config à coller.

**Conteneur (Docker ou Podman) sur macOS, Windows, Linux :**

```bash
curl -fsSL https://raw.githubusercontent.com/JR-Shdw/Horizon/main/tools/quickstart-laptop.sh | bash
```

**Natif (sans conteneur) sur Linux, WSL2 :**

```bash
curl -fsSL https://raw.githubusercontent.com/JR-Shdw/Horizon/main/tools/quickstart-laptop-native.sh | bash
```

Le chemin natif a besoin de `sudo` (paquets système + PostgreSQL). Il active
aussi le verrouillage mémoire du process entier quand l'hôte a du swap non
chiffré ; voir [Protection mémoire et swap](DEPLOYMENT.md#36-protection-mémoire-et-swap).

Les deux quickstarts laptop conservent le matériel de récupération sous le
compte de connexion pour simplifier l'usage. Sous Linux, utilisez le parcours
système séparé de [`AI-INSTALL-GUIDE.md`](AI-INSTALL-GUIDE.md) lorsque le
processus IA ne doit recevoir que son token MCP limité et que le mot de passe
maître ainsi que le token administrateur doivent rester réservés à root.

## Contrôle total (power user)

Un point d'entrée unique choisit une stratégie et dimensionne la stack :

```bash
sh tools/install.sh [--mode auto|docker|user|system] [--tier home|smb|heavy|super-heavy]
```

**Modes** (comment ça tourne) :

| Mode | Tourne en | Ce que vous obtenez |
|---|---|---|
| `auto` (défaut) | n/a | Docker/Podman si présent, sinon natif `system` (root) ou `user` (non-root) |
| `docker` | conteneur | Stack Compose (Docker ou Podman auto-détecté) |
| `user` | votre user | Natif, dirs XDG, `systemd --user` (fallback nohup), pas de service root |
| `system` | root | Natif, dirs FHS, systemd-system / rc.d, confinement SELinux/AppArmor |

**Tiers** (quelle taille) : un seul bouton pour conteneur et natif :

| Tier | Workers | RAM totale |
|---|---|---|
| `home` | 1 | ~600 Mo |
| `smb` | 5 | ~1.6 Go |
| `heavy` | 10 | ~2.7 Go |
| `super-heavy` | 20 | ~5 Go |

Sur le chemin conteneur un tier charge `tools/presets/<tier>.env` ; sur le chemin
natif il mappe vers `--workers` (la mémoire se dérive du nombre de workers). Les
détails et la référence de déploiement complète sont dans
[`DEPLOYMENT.md`](DEPLOYMENT.md).

## Couverture OS

| OS | Conteneur | Natif |
|---|---|---|
| Linux (Debian/Ubuntu/Arch/Fedora/Rocky/openSUSE) | oui | oui (driver par-OS) |
| WSL2 | oui | oui |
| macOS | oui | pas encore (utiliser le conteneur) |
| FreeBSD / OpenBSD / NetBSD | non (pas de Docker) | oui (natif, root) |
| Windows | via Docker Desktop | non prévu |

aarch64 est supporté sur les deux chemins. Le chemin natif partage un tronc
unique à base de drivers (`tools/install-native.sh` + `tools/drivers/<os>.sh`) ;
l'image conteneur est OS-agnostique, donc le chemin conteneur se comporte pareil
sur tout hôte qui fait tourner Docker ou Podman.

Le statut par OS, la surface complète des options d'`install-native.sh` et la
disposition système-vs-utilisateur sont dans
[`INSTALL-NATIVE.md`](INSTALL-NATIVE.md). Les niveaux de support par plateforme
sont dans [`COMPATIBILITY.md`](COMPATIBILITY.md).

## Vérifier que ça a marché

```bash
curl --cacert ~/rhorizon/certs/cert.pem https://127.0.0.1:8443/health
```

`/health` répond si le process tourne ; ça ne veut **pas** dire que le vault est
utilisable, parce qu'un vault en bonne santé est un vault scellé tant que
personne ne l'a déverrouillé. Adaptez le chemin de la CA et le port si vous avez
changé `--dir` ou `--api-port`.

## Après l'installation

Le vault est **scellé** à chaque boot, par design : un reboot ne laisse aucun
secret lisible tant qu'un humain n'a pas déverrouillé. Déverrouillez une fois,
et il reste ouvert pour vos crons et agents jusqu'au prochain reboot ou un seal
explicite.

Le premier unseal et le premier secret sont détaillés dans
[`QUICKSTART.md`](QUICKSTART.md). Ensuite [`DEPLOYMENT.md`](DEPLOYMENT.md) pour
le durcissement production, TLS, reverse-proxy/SSO, LDAP, multiworker, backup,
et le modèle de protection mémoire.

## Mise à jour

| Chemin | Procédure |
|---|---|
| Conteneur | [`DEPLOYMENT.md` section 10](DEPLOYMENT.md#10-mises-à-jour) : tirer les nouvelles images et recréer |
| Natif | [`INSTALL-NATIVE.md` section 10](INSTALL-NATIVE.md#10-procédure-de-mise-à-jour) : relancer l'installeur par-dessus l'install existante |

### Instance autonome en production

1. Avant la mise à jour, vérifiez que vous disposez d’une sauvegarde PostgreSQL
   récente dont vous avez testé la restauration. Si nécessaire, créez un
   `pg_dump` chiffré et conservez aussi vos archives d’audit sur disque.
   L’export du coffre depuis l’interface est partiel. [Procédure de sauvegarde](DISASTER-RECOVERY.md)
2. Gardez la politique d’audit actuelle (`auto` par défaut). Suivez la
   procédure conteneur ou native ci-dessus en conservant la base et les volumes
   existants. La migration SQL s’applique **en place, sans dump/import**.
   Sur une instance autonome, aucune configuration HA ni rotation de CA
   n’est nécessaire. Les utilisateurs conservent leurs identifiants.
3. Vérifiez dans les journaux de l’API que le schéma a été appliqué. Si le
   coffre est scellé après le redémarrage, déverrouillez-le avec vos moyens
   habituels. Vérifiez que `GET /readiness` répond HTTP 200, puis lancez
   `rhorizon audit verify` avec un compte habilité.

### Changer le chiffrement des secrets stockés

Le profil par défaut `xchacha20-aesgcm` conserve le format historique. Les
autres profils sont `aesgcm-xchacha20`, `aesgcm-aesgcm` et
`xchacha20-xchacha20`. Le premier nom désigne le chiffrement de la valeur,
le second celui de sa clé de données (DEK). Les deux algorithmes disponibles
sont AES-256-GCM et XChaCha20-Poly1305. Ce réglage couvre les secrets
statiques du coffre et leurs versions conservées.

1. Restaurez une sauvegarde PostgreSQL complète dans une base de test.
   Vérifiez une valeur courante, une ancienne version et la chaîne avec
   `rhorizon audit verify`. Conservez cette sauvegarde et les moyens de
   déverrouiller le coffre restauré.
2. Mettez à jour toutes les API, leurs extensions Rust, les processus de garde
   de clés et l’environnement de restauration, en gardant le profil par défaut.
   Les anciens binaires ne savent pas lire les lignes écrites sous un nouveau
   profil.
3. Configurez `RH_SECRET_STORAGE_SUITE` (Helm : `api.secretStorageSuite`)
   sur toutes les instances qui écrivent. Redémarrez, déverrouillez le coffre
   si nécessaire et vérifiez que `GET /readiness` répond 200. Les nouvelles
   écritures utilisent immédiatement le profil choisi.
4. Migrez les lignes existantes avec un jeton administrateur ayant le droit
   d’écriture. Exemple pour `RH_SECRET_STORAGE_SUITE=aesgcm-xchacha20` :

   ```bash
   curl --fail-with-body -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
     "$VAULT_URL/api/v1/vault/secrets/migrate-storage?target_suite=aesgcm-xchacha20&limit=25"
   ```

   Répétez jusqu’à obtenir `"has_more": false`. Chaque lot est atomique et
   traite au plus 100 lignes. Les lectures restent possibles, les écritures
   peuvent attendre brièvement. En cas de conflit avec une écriture, respectez
   le délai `Retry-After` de la réponse 409. Si le profil demandé diffère de
   celui du serveur, corrigez le réglage avant de reprendre. Après interruption,
   relancez le même appel. Les numéros de version sont conservés et chaque lot
   non vide laisse une entrée d’audit.
5. Relisez une valeur courante et une version historique, puis vérifiez l’audit.
   La migration se fait en place, sans dump/import.

**Retour à une ancienne version du logiciel.** Avant de réinstaller les anciens
binaires, remettez le profil historique sur toutes les instances, terminez la
migration avec `target_suite=xchacha20-aesgcm` et vérifiez les lectures. Gardez
un environnement de restauration compatible avec les sauvegardes prises sous
un autre profil. Restaurer la sauvegarde initiale fait perdre les écritures
postérieures à sa création.

### Ruptures de compatibilité en cas d’activation

| Option activée | Conséquence et ordre de mise à jour |
|---|---|
| Audit ML-DSA-65, y compris en instance autonome | Les anciens vérificateurs ne lisent pas les nouvelles preuves v2. Mettez à jour l’API, les processus de garde des clés et les outils de vérification hors ligne avant d’activer l’option. Conservez l’empreinte Ed25519 pour les anciens exports et distribuez la nouvelle empreinte par un canal de confiance. Revenir à `auto` agit sur les signatures futures. [Signature des journaux](POST-QUANTUM.md#changer-la-signature-des-journaux) |
| Enveloppes hybrides, cluster HA uniquement | Le mode hybride refuse les enveloppes v1. Un nœud sans clé hybride attestée risque la quarantaine à la prochaine rotation. Mettez à jour tous les nœuds et vérifiez leurs clés avant la bascule. [Contrôle des nœuds](../docs/howto/high-availability.md#rotation-envelopes) |
| Certificats mTLS ML-DSA-65, cluster HA uniquement | Un client ou un proxy incompatible peut perdre la connexion après renouvellement. Testez le parcours TLS en préproduction, conservez l’ancienne CA publique, puis coordonnez `rhorizon cluster rotate-ca` avec la distribution de la nouvelle CA. Contrôlez chaque nœud pendant le délai de grâce. [Rotation des certificats](../docs/howto/high-availability.md#cluster-certificates) |

## Désinstallation

Les installs natives ont leur reverser dédié. Il reprend la même dérivation de
chemins qu'`install-native.sh`, garde chaque étape sur une vérification de
présence, et peut être relancé sans risque, y compris sur une install à moitié
faite :

```bash
sh tools/uninstall-native.sh [--mode user|system] [--purge-db] [--yes] [--dry-run]
```

| Option | Effet |
|---|---|
| `--mode user\|system` | Quelle install défaire. Défaut `system`. Passez `user` pour une install `--mode user`, sinon il cherchera aux mauvais endroits |
| `--purge-db` | **Supprime aussi le rôle et la base PostgreSQL.** Sans cette option les données survivent à la désinstallation |
| `--yes` / `-y` | Saute la confirmation |
| `--dry-run` | Affiche ce qui serait supprimé et ne change rien |

Lancez-le d'abord avec `--dry-run`. Sans `--purge-db` vos secrets restent dans
PostgreSQL et une réinstallation les retrouve ; avec, ils sont perdus et seule
une sauvegarde les ramène. Voir
[`DISASTER-RECOVERY.md`](DISASTER-RECOVERY.md).

Pour une install conteneur, supprimez la stack et ses volumes depuis le
répertoire d'installation (`~/rhorizon` par défaut) :

```bash
cd ~/rhorizon && docker compose down -v      # -v supprime aussi le volume de la base
```
