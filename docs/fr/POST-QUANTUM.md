# Posture de résistance quantique

Les données au repos de rhorizon utilisent des primitives symétriques 256 bits
et un partage de secret à sûreté informationnelle. L'algorithme de Shor ne
casse pas ces primitives ; l'algorithme de Grover réduit la marge de recherche
exhaustive des clés symétriques. Le transport préfère un KEM hybride, tandis
que l'authentification interactive et les signatures de certificats restent
classiques.

Deux contraintes encadrent l'évaluation :

- **La cryptographie symétrique et l'échange à clé publique n'ont pas la même
  marge quantique.** Les primitives symétriques 256 bits configurées conservent
  une marge estimée à 128 bits sous Grover. Un mécanisme d'encapsulation hybride
  combine ML-KEM et X25519 classique pour l'échange TLS.
- **Une vieille version de protocole ou un échange de clés purement classique
  est un risque harvest-now-decrypt-later.** Un attaquant enregistre le
  handshake aujourd'hui et pourrait déchiffrer la session si un ordinateur
  quantique casse ensuite l'échange classique. L'opérateur doit vérifier la
  négociation hybride sur chaque chemin ; les fallbacks classiques configurés
  ne sont pas résistants au quantique.

## Primitives applicatives (données au repos, interne)

Évaluation aux tailles de clés configurées :

| Primitive | Rôle | Statut quantique |
|---|---|---|
| Argon2id | dérivation de la master key depuis le password | dépend toujours de l'entropie du mot de passe et du coût KDF |
| HKDF-SHA512 | dérivation des sous-clés | construction symétrique, non cassée par Shor |
| XChaCha20-Poly1305 | chiffrement des secrets (secret vers DEK), 256-bit | marge exhaustive estimée à 128 bits sous Grover |
| AES-256-GCM | double enveloppe (DEK vers dek_key) | marge exhaustive estimée à 128 bits sous Grover |
| HMAC-SHA512 | auth des tokens | construction symétrique, non cassée par Shor |
| Chaîne HMAC | tamper-evidence de l'audit | construction symétrique, sans dépendance à une signature publique |
| Shamir GF(256) | shares de failover cluster | sûreté informationnelle si les parts restent indépendantes et le seuil non compromis |
| HMAC bootstrap (ha_password) | JOIN HA cross-nœud | construction symétrique ; l'entropie du mot de passe reste déterminante |
| age passphrase (scrypt + ChaCha20-Poly1305) | backups chiffrés | dépend toujours de l'entropie du mot de passe et du coût KDF |

Le chiffrement stocké ne dépend pas d'un handshake à clé publique enregistré :
il utilise AES-256 / XChaCha20 sous une clé dérivée du mot de passe, et les
sauvegardes age utilisent le destinataire scrypt-passphrase plutôt qu'un
destinataire X25519. Les journaux principal et MCP disposent d’une politique de signature par ligne.

### Changer la signature des journaux

Mettre à niveau tous les lecteurs, API et processus de garde des clés avant
d’activer `RH_AUDIT_SIGNATURE_ALGORITHM=ml-dsa-65` sur chaque instance API
(Helm : `api.auditSignatureAlgorithm`). En mode `auto`, valeur par défaut,
l’API préfère Ed25519 et peut utiliser HMAC-SHA512. En mode `ml-dsa-65` ou
`ed25519`, l’écriture d’une entrée signée échoue si le signataire exigé est
indisponible. Les événements émis coffre scellé gardent le marquage `unsigned`.

La garde Rust dérive la clé ML-DSA-65 de la graine d’identité d’audit
existante avec HKDF-SHA512 et un domaine propre. Chaque ligne enregistre son
algorithme et l’empreinte de sa clé publique. Après un changement de politique,
vérifier les deux chaînes avec `/api/v1/vault/audit/verify` et
`/api/v1/vault/audit/mcp/verify`. Conserver les clés publiques historiques
de `vault_audit_signer_certs` avec les journaux lors des restaurations SQL.
Revenir à `auto` change les prochaines écritures. Les lecteurs doivent
toujours comprendre les lignes ML-DSA-65 déjà émises. Une signature occupe
6 618 caractères hexadécimaux, contre 128 pour Ed25519. Les checkpoints
Merkle enregistrés comme lignes du journal principal suivent cette politique.

## Primitives clients et périmètre (actuel)

Versions concrètes dans l'image livrée : OpenSSL 3.5.x, TLS 1.3, PostgreSQL 18,
Go 1.25, rustls avec aws-lc-rs.

| Surface | Primitive (actuel) | Type | Statut quantique |
|---|---|---|---|
| TLS UI / client (nginx) | TLS 1.3 `X25519MLKEM768` préféré | KEM hybride avec fallback classique | résistant seulement si le groupe hybride est négocié |
| PG vers API (asyncpg) | TLS 1.3 `ssl_groups=X25519MLKEM768:...` (PG 18 + OpenSSL 3.5) | KEM hybride avec fallback classique | résistant seulement si le groupe hybride est négocié |
| HA inter-nœuds | mTLS avec certificats Ed25519 ou ML-DSA-65 | identité du cluster | choix de la CA indépendant du groupe TLS |
| Rotation HA | X25519 ou X25519 + ML-KEM-768 | enveloppe par destinataire | mode hybride sur activation |
| Connecteurs Go (providers terraform / ESO) | `X25519MLKEM768` par défaut (Go 1.25) | KEM hybride | vérifier la négociation contre la cible |
| Agent Rust rh-* (fetch/inject/watch) | `X25519MLKEM768` via aws-lc-rs rustls | KEM hybride | vérifier la négociation contre la cible |
| WebAuthn / FIDO2 | ES256 ou RS256 à l’enrôlement | signature | classique (interactif, non harvestable) |

L’agent Rust utilise rustls avec aws-lc-rs pour sa connexion au coffre.
Lancer `tools/pq-verify.sh hôte:port` sur le point d’entrée TLS utilisé par
l’agent. Pour une autorité privée, définir `RH_VAULT_CAFILE` avec le chemin
de son fichier PEM pour le contrôle. OpenSSL exige TLS 1.3 et le groupe hybride.
La sonde Rust utilise les préférences de l’agent et lit le groupe négocié sur
la connexion authentifiée. Les deux sondes doivent confirmer `X25519MLKEM768`
sur cet hôte et ce port. Le contrôle porte sur l’échange de clés de ces deux
connexions. Les signatures des certificats et toute liaison TLS derrière un
reverse proxy demandent une vérification distincte.

## Symétrique vs asymétrique

| Classe | Sert à | Exemples | Statut quantique |
|---|---|---|---|
| Symétrique | données au repos, auth, KDF | AES-256-GCM, XChaCha20, HMAC-SHA512, Argon2id | clés 256 bits : marge Grover estimée à 128 bits |
| KEM (échange de clés) | handshakes TLS | `X25519MLKEM768` (ML-KEM-768 hybride, FIPS 203) | résistant au quantique lorsqu'il est négocié |
| Signature | certificats du cluster, WebAuthn | Ed25519 ou ML-DSA-65 pour le cluster, ES256 ou RS256 pour WebAuthn | selon la politique de chaque service |
| Partage de secret | failover HA | Shamir GF(256) | sûreté informationnelle sous ses hypothèses de partage |

Le groupe TLS négocié assure la confidentialité de la session. Le certificat authentifie le pair. Horizon configure ces deux mécanismes séparément.

## Configuration et vérification

`frontend/nginx-tls.conf` épingle l'échange de clés TLS 1.3 sur le groupe
hybride :

```
ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;
```

`X25519MLKEM768` est l'hybride IETF du X25519 classique et de ML-KEM-768. Le
lister en premier fait négocier les clients PQ-capables ; le fallback X25519 /
P-256 garde les clients plus anciens fonctionnels. PostgreSQL 18 reflète ça avec
`ssl_groups=X25519MLKEM768:X25519:secp256r1` (poser `PG_SSL_GROUPS` dans `.env`).

Prérequis, tous tenus par l'image épinglée : OpenSSL 3.5 ou plus récent (expose
`X25519MLKEM768` ; nginx rejette le groupe au démarrage sur un libssl plus
ancien) et TLS 1.3 (le KEM hybride est un groupe TLS 1.3 ; TLS 1.2 retombe sur
l'ECDHE classique).

Vérifier les deux implémentations TLS sur un coffre utilisant une autorité privée :

```bash
RH_VAULT_CAFILE=ca.pem tools/pq-verify.sh vault.example:8443
```

## Priorités de migration

1. **Transport de l’agent.** Vérifier chaque terminaison TLS empruntée par les agents. La prochaine étape est un mode optionnel qui refuse HTTP en clair et les négociations exclusivement classiques avant l’envoi des identifiants. Tester les anciens clients et les autorités privées avant son activation.
2. **Enveloppes de rotation HA.** Mettre tous les nœuds à jour avec la politique `x25519`, puis vérifier que chaque nœud a publié sa clé hybride signée. Activer `RH_CLUSTER_REKEY_ALGORITHM=x25519-ml-kem-768` partout avant la prochaine rotation. Ce mode refuse les enveloppes v1. [Procédure et requête de contrôle](../docs/howto/high-availability.md#cluster-cryptographic-policy)
3. **Preuves d’audit.** La politique des lignes s’applique aussi aux nouvelles ancres et aux manifestes d’export. En mode `ml-dsa-65`, ils utilisent le format v2. Les modes `auto` et `ed25519` produisent ces preuves en Ed25519 v1. Distribuer le CLI compatible et l’empreinte ML-DSA-65 par un canal de confiance avant la bascule. Coffre ouvert, lancer une vérification complète et contrôler que `verification_anchor.sig_alg` vaut `ml-dsa-65`. Conserver l’empreinte Ed25519 pour contrôler les anciens exports.
4. **Certificats mTLS.** Valider en préproduction les clients et proxys avec ML-DSA-65, puis définir `RH_CLUSTER_CA_ALGORITHM=ml-dsa-65` partout. Sur un cluster existant, lancer `rhorizon cluster rotate-ca`, distribuer la nouvelle CA aux magasins de confiance externes et contrôler le renouvellement des certificats client et serveur avec `rhorizon cluster preflight`. Les utilisateurs du coffre conservent leurs identifiants. WebAuthn garde sa propre politique.
