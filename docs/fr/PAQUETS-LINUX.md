# Installer Horizon par paquets sur Arch Linux et Debian

Les paquets ciblent Arch Linux rolling (x86-64) et Debian 13 « trixie » (amd64). Chaque machine peut installer uniquement les composants dont elle a besoin.

| Paquet | Contenu | Point d’entrée |
| --- | --- | --- |
| `rhorizon-client` | Client en ligne de commande du coffre | `rhorizon login`, `rhorizon status` |
| `rhorizon-mcp` | Serveur MCP sur stdio et hub de fédération | `rhorizon-mcp-server`, `rhorizon-mcp-hub` |
| `rhorizon-agent` | Agents Rust et passerelle locale du hub | `rh-fetch`, `rh-inject`, `rh-watch`, `rh-podman`, `rh-mcp-gateway` |
| `rhorizon-server` | API, module cryptographique Rust, custodian, interface web et unité systemd | `rhorizon-server.service` |

Le client inclut aussi les commandes d’exploitation `rhorizon backup export`, `rhorizon backup restore` et `rhorizon audit verify`. PostgreSQL et nginx se gèrent avec leurs propres paquets. Pour compléter une installation, le dépôt fournit séparément les outils [TLS](../../tools/rhorizon-tls) et [Git](../../tools/rhorizon-git), les [exemples systemd pour les agents](../../examples/systemd/) et les configurations [logrotate](../../contrib/logrotate/) et [Fail2ban](../../contrib/fail2ban/).

## Installation depuis les fichiers

Pour installer uniquement le client, depuis le répertoire contenant les paquets de **votre distribution** :

```sh
# Debian 13
sudo apt install ./rhorizon-client_*.deb

# Arch Linux, sur un système à jour
sudo pacman -Syu
sudo pacman -U ./rhorizon-client-*.pkg.tar.zst
```

Remplacez `rhorizon-client` par le composant voulu. Plusieurs fichiers peuvent être passés à la même commande. APT et pacman installent les dépendances système. Les dépendances Python de l’application et les binaires Rust sont livrés dans les paquets.

## Mettre le serveur en service

1. Préparez une base PostgreSQL 18 et un rôle Horizon propriétaire de cette base. Sur un serveur PostgreSQL neuf, `sudo -u postgres createuser --pwprompt rhorizon` puis `sudo -u postgres createdb --owner=rhorizon rhorizon` créent le rôle et la base. Pour reprendre une installation, utilisez sa base et ses identifiants existants.
2. Renseignez `RH_DATABASE_URL` dans `/etc/rhorizon/server.env` selon le modèle fourni. Encodez les caractères réservés du mot de passe dans l’URL. Le mode `verify-full` vérifie le certificat et le nom du serveur PostgreSQL. Pour une autorité privée, renseignez `RH_DATABASE_CA_CERT` avec un certificat lisible par le service. Conservez `server.env` accessible uniquement à root.
3. Installez nginx pour exposer l’interface et l’API en HTTPS. Copiez votre certificat et sa clé dans `/etc/rhorizon/certs/cert.pem` et `/etc/rhorizon/certs/key.pem`. Réservez la lecture de la clé au processus maître nginx. Incluez `/usr/share/rhorizon-server/nginx.conf.example` dans le bloc `http` de nginx, puis lancez `sudo nginx -t`. L’exemple écoute sur `127.0.0.1:8200` et transmet les requêtes à l’API sur `127.0.0.1:8201`. Pour desservir d’autres machines, copiez l’exemple sous `/etc/nginx`, adaptez `listen` et le nom DNS au certificat, et incluez cette copie.
4. Lancez `sudo systemctl daemon-reload` puis `sudo systemctl enable --now rhorizon-server nginx`. Rechargez nginx avec `sudo systemctl reload nginx` si le service tournait déjà. Consultez `journalctl -u rhorizon-server -b` pour diagnostiquer un échec.
5. Ouvrez l’interface en HTTPS pour initialiser et desceller le coffre. Conservez le jeton racine affiché à la première initialisation. Depuis un poste client, utilisez `rhorizon login https://nom-du-coffre:8200`. Si le certificat est signé par une autorité privée, définissez `RH_VAULT_CAFILE` avec le chemin du certificat de cette autorité avant la connexion.

Le gestionnaire de services crée les répertoires d’état, de journaux et d’exécution du compte dédié. Les modules dynamiques se configurent dans `/etc/rhorizon/dynamic-engines.ini`. Les politiques MCP d’exemple se trouvent dans `/usr/share/rhorizon-mcp/`. Le modèle nginx fourni correspond à un nœud autonome. Pour un déploiement HA, reprenez la configuration du proxy mTLS et les paramètres propres à chaque nœud.

## Mise à jour

Installez les nouveaux fichiers avec la même commande APT ou pacman. Ces paquets déclarent `server.env` et `dynamic-engines.ini` comme fichiers de configuration. Examinez les éventuels fichiers `.pacnew` ou les propositions de remplacement de dpkg. Sur Arch, reconstruisez le client et le serveur pour la nouvelle version mineure de Python lors d’un changement d’ABI. Les dépendances des paquets encadrent la version compatible.

Avant une mise à jour du serveur, sauvegardez la base, la configuration et le matériel de récupération selon votre procédure Horizon. Redémarrez ensuite le service, contrôlez son état et descellez le coffre si nécessaire. Pour passer d’une installation par script à ces paquets, arrêtez l’ancien service et reportez ses paramètres, ses certificats et ses chemins d’état avant de démarrer la nouvelle unité. Un seul service doit utiliser les données et le port d’un nœud.

## Construire et tester

Depuis la racine du dépôt, sur un hôte Linux x86-64 avec Git, GNU tar et Podman :

```sh
tools/build-linux-packages arch
tools/build-linux-packages debian
tools/test-linux-packages arch
tools/test-linux-packages debian
```

Les archives se trouvent dans `dist/packages/arch/` et `dist/packages/debian/`. Le test utilise une installation vierge de la distribution et une base PostgreSQL 18 jetable. Il installe les quatre archives individuellement, vérifie l’unité systemd, lance le serveur sous un compte dédié et lit un secret de test par le client, l’agent et MCP.
