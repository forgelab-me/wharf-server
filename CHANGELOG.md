# Changelog

All notable changes to `wharf-server` are documented here. Format loosely follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions match the `vX.Y.Z` git tags that trigger a release build.

## [Unreleased]

## [0.38.0] - 2026-12-24

### Added
- **A script can prepare a host and its accesses.** Through the API: mint an agent's enrollment token, approve or reject a pending host, set its name and address, create and change the shared Git connections, and add or remove registry credentials, with the rights the web pages give: an operator may approve and name hosts and read the connections, the rest is for administrators. A private key or a password goes in and is never read back. New scopes `hosts:write`, `git:read`, `git:write`, `registries:read` and `registries:write`; as for stacks, no scope that changes something is given by a sign-in of the app, only to a personal access token or an API client made on the web. The list of tokens now says *Can configure* for one that holds such a scope. No database migration.
- **A script can clean up a host.** Through the API: list images, volumes and networks with the containers that use them, remove those left over, and remove a stopped container Wharf did not deploy. The rights are the web's: an operator removes containers, the rest is for administrators, and Docker refuses what is still in use. New scopes `containers:write`, `images:read`, `images:write`, `volumes:read`, `volumes:write`, `networks:read` and `networks:write`; a sign-in of the app is given none of those that remove.
- **A script can back up and restore volumes.** Through the API: create backup destinations and jobs, initialize a repository, run a job, list a volume's snapshots, restore one into a new volume and follow the run. For administrators, with the new `backups:write` scope, which a sign-in never gives. A password or secret key is never read back, the repository password included: show it from the destination's page. Unlike on the web, a stored one does not follow a destination to another server: send it again. With `backups:read`, which a sign-in does give, an administrator's app can now also read where the backups go (address, user name, access key id) and list snapshots.
- **A script can change the remaining settings.** Through the API: set where notifications go and which container alerts are on, turn vulnerability scanning on or off and run it, manage the shared secret providers and how each Git stack connects to them, and change a stack's update policies or apply a waiting update. The rights are the web's: update policies are open to an operator, the rest is for administrators, and making an update apply by itself needs `stacks:deploy`. The webhook URL and provider credentials are never read back, and, unlike on the web, stored credentials are not carried over when a connection's settings change. Installing the Bitwarden tool stays on the web. New scopes `notifications:read`, `notifications:write`, `scans:read`, `scans:write`, `secret-providers:read` and `secret-providers:write`; a sign-in of the app is given the three that read.

### Changed
- Removing images, volumes and networks is written once, in `internal/actions`, for both the web pages and the API. Only what a host's agent has listed can be removed.
- The host, Git connection and registry operations are written once, in `internal/actions`, for both the web pages and the API.
- Backup destinations and jobs are written once, in `internal/actions`, for both the web pages and the API.
- The notification, secret provider and update policy operations are written once, in `internal/actions`, for both the web pages and the API.

### Fixed
- **A refused Git connection no longer keeps its name.** A missing password or a key that could not be read left an empty connection behind, and the same name was then refused as taken. Nothing is stored now; an empty one left by an earlier version can be deleted from its page.
- **The audit log keeps what a partly refused removal did remove.** When one of several selected images, volumes or networks could not be removed, none of the others was recorded.
- **A refused destination change no longer keeps its new password.** A name already taken was reported after the password or secret key had been replaced.
- **A refused secret provider change no longer keeps its new credentials.** A name already taken was refused, but the credentials typed with it had already replaced the stored ones.
- **A refused update policy change now changes nothing.** An unreadable window, or a setting the compose file owns, refused the form after the settings before it had already been saved, without a line in the audit log.

## [0.37.0] - 2026-12-24

### Added
- **A JSON API for a mobile app, on a port of its own.** `:9444` (`WHARF_API_ADDR`), HTTPS only, with the controller's certificate by default (its fingerprint is the one on the Hosts page) or, with `WHARF_API_TLS_CERT_FILE` / `WHARF_API_TLS_KEY_FILE`, a certificate of its own that names the address phones use. In Docker, publish the port to use it. The controller identity the agents pin is never touched; a configured file that cannot be read stops the start instead of falling back; a renewed file is picked up within a minute. An app signs in with the password typed in the app (`POST /api/v1/auth/login`) or with the identity provider's page in a system browser sheet (SSO, PKCE-bound, ending in `wharf://auth?code=…`), and gets a **device token** (`wdt_…`) that holds the scopes the app asked for (`hosts:read`, `containers:logs`, `containers:operate`, …), never more than the account's role allows; asking for none gives every read and no way to act. Only the token's hash is kept; it lasts 90 days after its last use, and for an SSO account 30 days after the sign-in; the account's role is read on every request, and deleting an account or changing or resetting its password signs its phones out. Logs come 2000 lines at most: the web page's *all* is not offered. Nothing is paired in advance: a device is just the record of one sign-in. Reads: hosts, stacks, containers (and their logs), events. A sign-in can only act with `containers:operate`: restart and stop a container. The password sign-in shares the web form's failed-attempt limiter, refuses a controller that turned local sign-in off, and issues nothing while the account must change its password. Sign-ins, sign-outs, revocations and the actions a device makes are in the audit log (`device.*`, category *Mobile devices*). With SSO, register `https://<controller>:9444/api/v1/auth/oidc/callback` at the provider next to the UI's redirect URI. The contract is in [`docs/openapi.yaml`](docs/openapi.yaml) (OpenAPI 3.1, held to the served routes by a test: an operation served and not described, or the reverse, a missing 401, a scope that differs from the route's, a dangling `$ref`, fail the build) with the reasoning in [`docs/api-v1.md`](docs/api-v1.md).
- **Scripts sign in without anybody's password.** A **personal access token** (`wpat_…`), made on *Sessions & devices*, acts as your account with the scopes you tick, for 30, 90 or 365 days or until you revoke it (30 days at most with SSO). An **API client**, made under *Settings → API clients*, belongs to the controller rather than to a person: every administrator sees it, and it trades its ID and secret for a one-hour token at `POST /api/v1/oauth/token` (OAuth 2.0 client credentials); a client can be given a new secret, which ends the old one and its tokens at once. Personal tokens are deleted with their account or with a change of its password. Each secret is shown once and only its hash is kept. What they do is in the audit log. Two new tables and a new column, created at start-up; nothing to migrate by hand.
- **A script can create and deploy stacks.** Under `/api/v1/stacks`: create, read the definition, edit a local stack's compose file and revisions, set its secrets (only their names are ever read back), rename, change the trigger or the source, deploy, undeploy and delete, under the same rules as the web forms; `GET /api/v1/deployments/{id}` says how a deployment went. Two new scopes: `stacks:write` describes what would run and `stacks:deploy` makes it run. **Together they are root on every host**, so they are only given to a personal access token or an API client, ticked on the web, never by a sign-in of the app. A stack created or edited this way is in the audit log with the token or client that did it. No database migration.
- **The app can show what the backups did.** `GET /api/v1/backups` (administrators only) gives the controller's own backup and each volume backup job with their latest runs: status, when, and why one failed. Destinations and credentials are not returned. No database migration.
- **The app can show CPU and memory.** `GET /api/v1/hosts/{id}/stats`, `/api/v1/containers/{id}/stats` and `/api/v1/stats/stacks` give the figures the web pages show, measured by the agents when asked; nothing is stored. A host's figures are its containers added up. Stack figures need agent 0.7.0 or later.
- **The app can show the latest deployments.** `GET /api/v1/deployments` (`limit`, 20 by default, 100 at most) returns what the dashboard's *Latest deployments* table shows: the stack, the host, what was done (`up`, `down`), how it was triggered, its status (`queued`, `running`, `succeeded`, `failed`) and when. It asks for the `stacks:read` scope; a deployment's output stays in the web interface. It reads what is already stored: no database migration.
- **Choose which doors to open:** `WHARF_ENABLE_UI` and `WHARF_ENABLE_API` (both `true` by default). With the UI off, the API port also serves the Git webhooks. A value that is not a boolean, or both turned off, stops the start.
- **A *Sessions & devices* page.** The link next to *Change password* lists the phones and the browsers signed in to your account, and signs out one of them or all of them. An administrator can also show every account's and disconnect them one at a time, for a lost phone. No database migration.

### Changed
- The step from an identity provider's code to a Wharf account (groups, roles, allowlist, first-login provisioning) moved out of `oidcCallbackHandler` into `oidcAuthenticate`, shared by the web sign-in and the app's, so the two cannot drift. The web sign-in behaves as before (tested against a stand-in provider).
- What restarting, stopping and removing a container do is written once, in `internal/actions`, for both the web buttons and the API. The package knows nothing of HTTP (checked by a test). Nothing changes in use.
- The stack operations moved there too. From the web, a stack can now only be created on an approved host, the only ones the form offers, and a Git stack needs a repository address.
- New table `devices`, created at start-up; nothing to migrate and nothing to undo when going back to 0.36.1.

### Fixed
- **Creating a stack under a name already taken says so**, instead of answering with a server error and the database's message.
- **An upgrade no longer shows new pages with the old stylesheet.** The stylesheet was always asked for at the same address, so a browser or a proxy (Cloudflare keeps a `.css` for four hours) could still hold the previous release's file: after 0.36.0 that showed as a *Skip to content* link at the top of every page. The address now carries a fingerprint of the file (`/static/style.css?v=…`), so it changes whenever the file does.

### Security
- **A Git stack's repository address could run commands on the controller.** Anyone who could create a Git stack, operators included, could have the controller run a program of their choosing through that field. Such an address is now refused, and the controller only ever passes it to Git as an address. Every released version with Git stacks is affected: after upgrading, look for a stack whose repository address starts with `-`.
- **A wrong password is in the audit log**, for an account that exists, from the web page as from the app, with the address it came from. Names that are no account are not kept.
- **A sign-in through the identity provider no longer shows the provider's error.** Anyone could read it, address included; it is in the server's log now.
- **The app's host figures are measured at most every 15 seconds per host**, however many times they are asked for.

## [0.36.1] - 2026-12-23

### Security
- **The sign-in lock no longer lifts after many failures.** After a few dozen wrong passwords in a row, the delay between tries was computed wrong and no longer applied, so guessing could go on at full speed. It now stays at five minutes.
- **Sign-in attempts no longer fill the controller's memory.** Each name that was tried was kept as typed, whatever its length. Only a fixed-size digest is kept now.

## [0.36.0] - 2026-12-19

### Changed
- **Destructive actions ask with a dialog that names what they act on.** Stopping, removing or deleting a container, stack, user, Git connection, registry credential or file, rejecting an agent, and the other confirmations, no longer use the browser's plain "OK / Cancel" box. The dialog says *Stop web-1?*, has a button that says *Stop web-1*, keeps focus on *Cancel* so Enter never confirms by reflex, and is a real dialog for a screen reader. Renaming a file in a volume uses the same kind of dialog.
- **The mobile app wears the console's identity.** Its teal replaces the iOS blue, and the app icon, the Android adaptive icon, the splash screen and the favicon are the console's anchor on its dark navy, in place of the Expo template's artwork.
- **The web console's stylesheet has named colours and spacing helpers** in place of about 230 inline `style` attributes and a handful of hard-coded colours. Nothing looks different.
- **The web console works on a tablet and a phone.** Under 900 px the sidebar becomes a drawer opened by a menu button in the top bar (Escape or a tap outside closes it, and the page behind it is inert while it is open). Under 700 px the top bar, panels and filters tighten to the screen width, key/value tables read label over value, the copy and download buttons of a code box sit under the text instead of over it, and form fields are 16 px so iOS does not zoom the page. Wide tables and graphs scroll inside their panel instead of the whole page, and touch screens get larger buttons. Nothing changes at 901 px and up.

### Fixed
- **The web console is usable with a keyboard and a screen reader.** Form fields now have a name a screen reader can announce (the label was never tied to its field, sign-in and password pages included), and clicking a label focuses its field. Sortable table headers can be reached with Tab and sorted with Enter or Space, and announce their order. Keyboard focus is drawn as a clear ring everywhere (text fields only changed their border colour before), there is a *Skip to content* link, the current page is marked in the sidebar, toasts and error banners are announced, and the live resource charts have a text alternative. Muted text is lighter, to reach a 4.5:1 contrast on every surface, and animations stop for people who ask their system for less motion. The sign-in and password fields now carry the `autocomplete` hints that let a password manager fill them.

## [0.35.1] - 2026-12-18

### Security
- **The password of a volume's driver options is masked** on the volume's detail page: `o=addr=…,username=…,password=…` of a cifs volume now shows `password=••••••••` (`pass=`, `passwd=` and `pwd=` too). It used to show the share's password to any admin who opened the page.

## [0.35.0] - 2026-12-18

### Added
- **The Driver column of Volumes says what a local volume is.** A `local` volume backed by a share, a bind or a tmpfs shows as *local (cifs)*, *local (nfs)*, *local (bind)*… instead of *local*, which looked the same as a plain volume on the host's disk. Needs agent 0.19.0 or later; an older agent shows *local* as before. The type is stored with the host's volume snapshot (a new `fs_type` column, added on start).

## [0.34.1] - 2026-12-18

### Fixed
- **A service with `build:` is no longer tracked for image updates.** It was skipped only when it had no `image:`; one with both (the usual form, where `image:` names what the build produces) got an image policy, so after every deploy the controller asked the registry for a digest of a name that only exists on the host, and the failure was recorded where nothing shows it. Such a service now has no policy row, and any existing one is removed at the next deploy. Goes with agent 0.18.0, which builds these services at each deploy, but neither needs the other.

## [0.34.0] - 2026-12-08

### Added
- **Remove stale locks, on a backup job's page.** When a test or a run says *the repository is locked by another operation* and nothing is running, **Remove stale locks** clears what an interrupted run left behind (restic's rule: no refresh for 30 minutes). Under *The repository stays locked*, **Remove every lock** also removes the recent ones; it asks for confirmation and is refused while a run of the same host and destination is in progress. Both are recorded in the audit log (`volume_backup.repository_unlock`) and need agent 0.17.0 or later.

## [0.33.0] - 2026-12-07

### Added
- **Browse a snapshot of a volume backup, and download from it.** **Browse files…** on a job's page lists the folders of one volume as they were when a snapshot was taken (newest snapshot first, a picker for the others, a breadcrumb) and sends one file, or one folder as a `.zip` or `.tar`, to the browser. Nothing is restored and nothing is written: the agent of the host that made the backup reads the repository, and the data passes through the controller as a stream, without being kept. The agent opens its own request to `POST /agent/backup-downloads/{id}` (an identifier that is used once and is only good for the host it was made for), because the tunnel carries commands and not gigabytes. A download is a POST with the usual CSRF token, admin only, always an attachment (`nosniff`, `no-store`), limited to 4 GiB and audited as `volume_backup.browse_download` (job, volume, path, start of the snapshot id, never the content). A failure before the first byte (a path that is not in the snapshot, a lock, a wrong key) comes back as a message on the page; a failure after it cuts the connection, so a short file is never presented as whole. A folder shows its first 2000 entries and says when there are more. Needs agent 0.16.0 or later (`minAgentForBrowse`); an older agent is refused with a sentence.

## [0.32.0] - 2026-12-07

### Added
- **The policy of a stack's certificates can be declared in the compose file.** `wharf.cert.policy: pinned | auto | propose` on a service sets the policy of **every** certificate the stack reads through `ref+infisicalcert://` (they come from `secrets.refs.yaml`, not from one service, so the label is the stack's, whichever service carries it). It is read after every successful deployment, once the rows of the certificates that deployment read exist, so a stack's first deployment already follows it. The compose file is the source of truth, as for the image labels: the selector of the *Certificates* panel is shown locked (*set by the compose file*) and a change made from the page is refused (409); remove the label and the setting is the page's again, with the value it last had. A value that is not a policy, an unknown `wharf.cert.*` label, or two services that declare different policies change nothing, leave the setting unlocked, and are shown under the selector; a deployment that has succeeded never fails for it. Two columns on `cert_policies` (`managed`, `labels_note`), added at startup.

## [0.31.0] - 2026-12-06

### Added
- **A scheduled backup of the controller itself, to an S3 destination.** **Settings → Backup & Restore → Scheduled backup to S3**: a cron schedule (`30 3 * * *`), an S3 destination, and how many to keep. The same archive as the download (both databases and the identity), taken on schedule and written by the controller to `<prefix>/controller-backups/wharf-controller-<UTC time>.tar.gz.age` in the destination's bucket: nothing is mounted, and no agent is involved. **It is always encrypted, to an age public key**: Wharf makes the key pair when you turn it on, shows the private key **once**, and keeps only the public key, so the controller (and anyone who reads the bucket) cannot open what it has uploaded; you can also paste your own public key. The upload is checked by reading its size back. After each successful upload the older archives beyond *Keep* are removed (only files this feature wrote, never the one just uploaded; 0 keeps all). A failure is recorded in the history, notified, and explained (*the endpoint refused the secret key*, *the bucket does not exist*, *the certificate is not trusted*…), without echoing a key. **Test the destination** writes and removes a small object, which is the proof of write access that a volume backup's read-only test cannot give. Backups run on the schedule, from **Back up now**, and are audited (`backup.scheduled_run`, `backup.scheduled_settings`, `backup.scheduled_test`).
- **Restore accepts a private key.** *Restore from a backup* takes, in the same field as before, either the passphrase a download was encrypted with or the `AGE-SECRET-KEY-1…` of a scheduled backup. Without Wharf: `age -d -i key.txt file.age`.
- A small S3 client of its own (`internal/s3client`: AWS Signature Version 4 over the standard library, checked against AWS's published examples), so the controller gets no SDK and no new dependency. Certificates are always verified, a private CA can be given, redirects are never followed.

### Changed
- New tables `controller_backup_settings` and `controller_backup_runs` (the last 365 attempts), created at start-up; nothing to migrate and nothing to undo when going back to 0.30.0. A run that a restart interrupted is marked as failed at the next start.
- If the controller is down at the scheduled time, that backup is not taken (as for the volume backups); the next one runs normally.

## [0.30.0] - 2026-12-06

### Added
- **S3 as a backup destination.** **Settings → Backup destinations → Add an S3 bucket**: endpoint (`https://…` or `http://…:port`), bucket, optional prefix and region, access key and secret key, and an optional CA certificate for an endpoint signed by your own authority (certificate checking is never turned off). Volume backups, restores and the repository password work as for a SMB share: one encrypted restic repository per host, `s3:<endpoint>/<bucket>/<prefix>/<host id>`. Nothing is mounted on the host, so it only needs a route to the endpoint. The secret key is write-only and kept in the isolated key store with the repository password, never in the main database, an audit entry or a page; the access key is a setting, like a SMB user name. The destination's **Test** reads the host's repository to prove the route, the certificate, the keys and the bucket, and says which of them is wrong; it writes nothing (a key that may read but not write is found by **Initialize the repository** or the first backup, which also creates a missing bucket). An S3 destination is refused for a host whose agent is older than 0.15.0, with a message that says to update it; a share still works with 0.9.1. Tested against a real [versitygw](https://github.com/versity/versitygw), so a NAS that only exposes SMB can serve S3 and keep the objects as plain files. See [Volume backups](https://wharf.forgelab.me/guide/volume-backups#prepare-a-bucket-s3).

### Changed
- The destinations list says what each one is (`SMB 3.0`, `S3`) and where; the *Add* button became two. Wording that said "the share" now says "the destination". A destination's type is fixed at creation. A SMB destination sends the agent exactly what it sent before, so a 0.9.1 agent keeps working with it.

## [0.29.0] - 2026-12-06

### Added
- **A Git stack can have several compose files.** The compose file path field takes a comma-separated list (`compose.yaml,deploy/compose.prod.yaml`), given to `docker compose` in that order as repeated `-f`. Up to ten, each validated like a single path, none repeated; spaces around the commas are removed when it is saved. The first file sets the project folder. A stack with one path behaves exactly as before and nothing is migrated. Needs agent 0.14.0 on the stack's host: with an older agent the deployment (and the teardown) is refused with a message that says to update the agent, because that agent would silently take the first file alone. See [Stacks](https://wharf.forgelab.me/guide/stacks#several-compose-files).
- **Leave a service out of its stack's state: `wharf.ignore: state`.** A one-shot service (a migration, an initialisation job) that exits no longer keeps its stack at `partial 2/3`. Its containers are not counted in `running n/n`, and are shown tagged *ignored* on the stacks list. Only the displayed state changes: the service's crashes still reach the events journal and the alerts. Refreshed at every successful deployment, so a stack reads the label from its next deployment on.

### Changed
- The deployment command carries `compose_paths` (the whole list) next to `compose_path` (the first file) when a stack has several files. A new `stacks.ignored_services` column is added at start-up; going back to 0.28.0 needs nothing.

## [0.28.0] - 2026-12-06

### Added
- **An Events page: the journal of what Docker does to your containers.** Under Docker Resources. Each agent reads its host's `docker events` and reports out-of-memory kills, crashes (a non-zero exit nobody asked for), health changes (unhealthy, healthy again), clean exits, stops and starts — including containers Wharf did not start. A stop that follows a `docker stop`, `compose down` or a redeploy is told apart from a crash, and an out-of-memory kill is recorded once, not also as a crash. Filter by host, kind and stack; 200 per page with a link to older ones. Kept 30 days and at most 5 000 per host, pruned daily. Needs agent 0.13.0: the page lists the hosts whose agent is older. See [Events and auto-heal](https://wharf.forgelab.me/guide/events).
- **Container alerts.** With a notification target, a message when a container runs out of memory (at most one per container every 10 minutes), keeps crashing (3 times in 10 minutes, one message, then again after 30 quiet minutes), becomes unhealthy (and when it recovers), or is touched by auto-heal. A single crash that Docker recovers from is in the journal only. Four switches under **Settings → Notifications → Container alerts**, all on by default; changing them is audited as `notifications.alerts_change`. An event older than an hour is recorded but not announced.
- **Auto-heal (agent 0.13.0).** A container labelled `wharf.heal: restart` is restarted by its host's agent when Docker marks it `unhealthy`, at most `wharf.heal.max` times in 30 minutes (3 by default), after which the agent gives up and the controller says so. The agent decides on the host, from the container's own labels, so it works with the tunnel down; the controller only records and announces what it did (`healed`, `heal_failed`, `heal_gave_up`).

### Changed
- The tunnel carries a new `events` message. A controller older than 0.28.0 ignores it with a log line, so a newer agent can be rolled out first.
- New tables `host_events` and `alert_settings`, created at start-up; nothing to migrate and nothing to undo when going back to 0.27.0.

## [0.27.0] - 2026-12-06

### Added
- **Image update policies can be declared in the compose file.** Three labels on a service: `wharf.update.policy` (`pinned`, `auto` or `propose`), `wharf.update.window` (below) and `wharf.update.block` (`never` or `worse`, below). They are read after every successful deployment, like the rest of the **Images** panel. **A setting the compose file declares is the source of truth**: the stack page shows it locked (*set by the compose file*), and the form refuses to change it (`409`, naming the label). Remove the label and the setting is the page's again, keeping its last value. A value that cannot be read (`wharf.update.policy: yolo`) is ignored and shown under the service name, never a deployment that fails after the fact. See [Image update policies](https://wharf.forgelab.me/guide/image-policies#declare-them-in-the-compose-file).
- **An apply window for automatic updates.** `02:00-05:00`, `sat,sun 22:00-04:00` or `mon-fri 01:30-04:00 Europe/Paris`: an **Auto** policy only redeploys inside its window. Outside it the update stays available (*Waiting for window*) and the first check inside the window applies it. A window can cross midnight, and belongs to the day it starts on. The zone is optional (the controller's by default). **Apply** ignores the window. Set it on the stack page or with the label.
- **Hold back an automatic update that is worse than the running image.** A policy set to **Hold back if worse** (`wharf.update.block: worse`) compares the scan of the image that would come next with the scan of the one running, and does not apply it when it has more fixable critical vulnerabilities, more fixable critical and high ones together, or a known-exploited one (below) that the running image does not have. Off by default, and per policy. Nothing is held back when there is nothing to judge by, and the audit log and a notification say so: scanning is off, the new image's scan failed, or the running image has no scan. A held-back update shows *Held back* with the numbers; **Apply anyway** goes ahead, and the audit log records what it overrode. A manual deployment is never held back. If the new image has not been scanned yet, the scan is started and the update waits for it. Needs [vulnerability scanning](https://wharf.forgelab.me/guide/vulnerability-scanning).
- **Known-exploited and exploit-probability data on scan results (optional).** Under **Settings → Vulnerability scanning → Exploitation data**: the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog and [FIRST EPSS](https://www.first.org/epss/) scores. Findings get an *exploited* badge (with the federal due date and a ransomware mark when CISA lists them) and an **Exploitation** column with the EPSS percentage; the findings page gains a **Known exploited only** filter and a count. **Off by default**: turning it on makes the controller download two public files (about 4 MB) every 20 hours or so, nothing about your fleet is sent, and a failed download keeps what was held. The data is for CVE ids only, and only those found by your scans are scored.
- Audit actions: `stack.image_update_blocked` and `stack.image_update_ungated` (user `auto-update`), and `scan.threat_intel_enable`, `scan.threat_intel_disable`, `scan.threat_intel_refresh`. Two notifications: *an update was held back*, and *an update went ahead without the vulnerability check*. Each is sent once per image digest.

### Changed
- The vulnerability scanning page no longer says nothing is ever blocked: scan results still only inform, except for an automatic update whose policy asks to be held back.
- `time/tzdata` is built in, so a named zone in a window works on the Alpine image.
- The controller adds the columns `apply_window`, `block_mode`, `managed`, `labels_note`, `blocked_digest` and `blocked_reason` to `image_policies`, and the tables `threat_intel_settings` and `cve_intel`, when it starts. Nothing to do by hand, and **no agent update is needed**. A stack picks up its labels at its next successful deployment.

## [0.26.0] - 2026-12-05

### Added
- **`{host}` in secret paths, next to `{stack}`.** It stands for the id of the host the stack runs on, so one `secrets.refs.yaml` can keep a folder per server: `ref+infisical://<project id>/prod/{host}/{stack}#/smb` reads `prod/docker1/traefik-1` for the stack `traefik-1` on `docker1`. It works in the path of a reference and in a connection's [path rules](https://wharf.forgelab.me/guide/path-rules#the-host-id) (`<project id>/prod/{host}/{stack}`), with any provider, and the rule is checked on the path that results, as it is for `{stack}`: `traefik-1` cannot read another host's folder, nor another stack's. The binding form and the stack's page show the rule with the host already put in. It is the host's **id**, not its display name (made from the machine's name when it enrolled, lowercase letters, digits and `-`), and like `{stack}` it must be followed by `_`, `/` or the end of a rule. It is never available after `#/`.
- A stack with no host cannot use it: a reference that names `{host}` fails the deployment with *{host} cannot be used: this stack has no host*, and a path rule that names it allows nothing for that stack (the connection's other rules still apply). The host is the one the controller holds for the stack, never one a repository can choose. Moving a stack to another host changes what `{host}` stands for, so the secrets have to be in the new host's folder before its next deployment. A path that uses only `{stack}` is not affected. The agent is not involved: no update is needed.

## [0.25.2] - 2026-12-05

### Changed
- **Vulnerability scanners updated: Trivy 0.74.0 → 0.77.0 and Grype 0.119.0 → 0.122.1.** The controller downloads the scanner binary itself, pinned to one version and checked against the SHA-256 of the release archive (amd64 and arm64); both pins and checksums are new, taken from each release's own `checksums.txt`. Grype 0.122.1 fixes gaps in its JVM version comparison and a false match of Apache Airflow CVEs on `pkg:pypi/lightning`. **Nothing to do by hand**: a controller that has scanning on downloads the new binary at its next scan pass, and the **Scanner** line of the vulnerability scanning page shows the new version. The binary of each version has its own folder in the scan cache, so **the previous one stays on disk** (about 160 MB for Trivy) until you delete it or use the page's data removal. The vulnerability database is downloaded separately and is not affected, and a stored scan result is not redone just because the scanner is newer. No agent update is needed.

## [0.25.1] - 2026-12-05

### Fixed
- **The Images page showed images as *unused* while a container was running them.** "Used by" was worked out by comparing the image's `repository:tag` with the image name a container was started with, which is wrong whenever those two strings differ: a container started from `nginx` with no tag (the image is listed as `nginx:latest`), a container whose tag has since moved to a newer build (it keeps running the old image, now `<none>`), and every additional tag of an image (only the tag the container names matched). The controller now matches on the id of the image each container runs, which the agent already reports, and keeps the name comparison only for a container reported by an agent that predates it. The name comparison also now assumes `:latest` for a reference without a tag, and no longer mistakes a registry port (`localhost:5000/app`) for one. **Clean up unused images** follows the same list, so it no longer selects an image that is in use. Nothing to do by hand and no agent update is needed.

## [0.25.0] - 2026-12-03

### Added
- **A renewed certificate can redeploy the stack that reads it.** Until now nothing redeployed a stack when Infisical's Certificate Manager issued a new certificate for a `ref+infisicalcert://` reference: a polling stack only deploys when its branch moves, so the renewal waited for someone to click **Deploy now**. Each certificate a Git stack's `secrets.refs.yaml` reads now gets a row under a new **Certificates** panel on the stack's page, next to **Images**, with the same three policies as image updates: **Pinned** (the default, never checked), **Auto** (redeploys once a newer certificate exists) and **Propose** (flags *New certificate available*, sends a notification, and leaves it to **Apply**). *Newer* means another certificate of that name in that application that expires later than the one the stack runs. There is one row per application and common name, however many fields of the certificate are read and whatever the case of the name, and a row is created by the first **successful** deployment that read it, never ahead of one (`POST /stacks/{id}/certificates/policy`, `POST /stacks/{id}/certificates/apply`). The panel shows the applied and the available certificate's expiry date and id, the time of the last check and its error, and is only there for a stack that reads at least one certificate. See [Infisical Certificate Manager](https://wharf.forgelab.me/guide/infisical-certificates#redeploy-when-a-certificate-is-renewed).
- **The certificate a deployment used is recorded, and applied only if the deployment succeeded.** While the agent's `/agent/resolve` call resolves the references, the controller notes which certificate the provider picked for each one (its id and expiry date — the same pick the deploy used, not a later search); a successful result turns that into the row's *Applied* certificate, and any other end forgets it. A certificate issued during a deployment is therefore not counted as applied by it, a failed deployment changes nothing, a reference removed from `secrets.refs.yaml` loses its row at the next successful deployment, and a changed reference starts from nothing. No certificate, key or password is stored: only ids and dates. The controller adds the `cert_policies` and `deployment_certs` tables to its database when it starts; there is nothing to do by hand, and no agent update is needed. **A stack that already reads certificates has no row until its next successful deployment**: deploy it once after updating (**Deploy now**), and its **Certificates** panel appears.
- **A global check, every hour, that only asks which certificate is newest.** It covers every row that is not pinned and uses the Certificate Manager's search call and nothing else: it never asks for a certificate's bundle or a PKCS#12 export, so monitoring a renewal never reads a private key. It goes through each stack's own connection — `Job.Effective`, so the credentials and the allowed paths or path rules apply exactly as at a deploy, and a stack that may not read `<application id>/<common name>` is neither checked for it nor given the answer another stack found — and asks once for all the stacks that read the same certificate through the same connection and the same credentials (the key is connection, application and name, not the path). A failed check is written on the row, as the image check does for a digest, and keeps the last good answer. An **Auto** row enqueues one deployment per stack with the trigger `cert-update`, unless one is already waiting, and writes `stack.cert_update_auto` to the audit log under `auto-update` with the certificate names and their old and new ids, never a value; setting a policy and clicking **Apply** are audited as `stack.cert_policy_change` and `stack.cert_update_apply`. See [Audit log](https://wharf.forgelab.me/guide/audit-log).
- **Two notifications.** A **Propose** row that finds a newer certificate notifies once per certificate. And when the certificate a watched row runs ends within 14 days while nothing newer exists — what a renewal that did not happen looks like — it notifies once (*has expired* once it is past), and the row shows **Expires soon**. A pinned row is not looked up, so it never says anything; neither does a row whose check failed. Both use the same in-memory *already announced* tracking as the host and version notifications, so a controller restart announces a condition that still holds once more. See [Notifications](https://wharf.forgelab.me/guide/notifications).

### Changed
- The documentation no longer says that a renewed certificate always needs a manual **Deploy now**: it does unless a certificate policy is set to **Auto**.

## [0.24.0] - 2026-12-02

### Added
- **The branch and the compose file path of a Git stack can be changed.** Until now the only way to point a stack at another branch was to undeploy it (which stops it), delete it and create it again, and that lost its deployment history, image policies, secret connections and age key. An admin edits them from the stack's page (`POST /stacks/{id}/source`); the stack is neither stopped nor deleted. **Saving does not redeploy**: the stack keeps running what it runs, and its page says *Source changed — not deployed yet* until a deployment is queued (**Deploy now**, a webhook, an image update, or the next check of a polling stack). The change is recorded in the audit log as `stack.source_update`, with the old and new branch and path (never the repository URL). The branch must be a valid Git branch name and the path relative to the repository (no `..`), and a local stack is refused. **Creating a Git stack applies the same check**, which it did not have: a branch such as `--upload-pack=...`, an empty branch or a path outside the repository is now refused with a message instead of being stored and failing at the first deploy (and the branch and path are stored without surrounding spaces). A stack that already exists with an unusual value keeps working until its source is edited. Wharf does not check that the branch exists when you save. **The repository URL is not editable**: the credential is tied to it, and so are the files the stack's age key and secret references were made for. To use another repository, create a new stack. See [Stacks](https://wharf.forgelab.me/guide/stacks).

- **A polling stack deploys at its first check after its source changes.** What the poller remembers is the head of the branch it asked about, so a change resets it, along with the stack's *Last checked* and *Last seen commit*. The next check then deploys, instead of recording a starting point like a new stack's first check, or skipping a new branch that sits on the commit the old one was last seen at. A check that was already running when the source changed is discarded rather than recorded over that reset. The controller adds a `source_changed` column to its database when it starts; there is nothing to do by hand.

## [0.23.0] - 2026-12-02

### Added
- **Certificates from Infisical's Certificate Manager.** A Git stack's `secrets.refs.yaml` can read a certificate and its private key instead of keeping them in the repository: `ref+infisicalcert://<application id>/<common name>#/<field>`. The fields are `pfx` (a PKCS#12 file, for an application that wants a `.pfx`), `pfx_password` (the password of that file), and `cert`, `chain`, `fullchain` and `key` (PEM, for a server such as Traefik). Wharf takes the active certificate of that exact common name that expires last in the application, so a certificate renewed in Infisical is used by the next deploy with no change to the reference. `pfx` and `pfx_password` come from one export: Infisical makes the file with a random 32-character password that Wharf generates at each deploy. The connection (**Settings → Secret providers → Infisical Certificate Manager**) has the fields of the Infisical one, and is a separate connection so that a dedicated machine identity can be used: it can read private keys. [Path rules](https://wharf.forgelab.me/guide/path-rules) apply to `<application id>/<common name>`. **Wharf only reads**: it never issues, renews, revokes or deletes a certificate. Tried with a machine identity that has the Product Member role of Certificate Manager and the Operator role on the application. See [Infisical Certificate Manager](https://wharf.forgelab.me/guide/infisical-certificates).
- **A secret can be a file.** `pfx` is binary, which a variable cannot hold. The controller now sends such a value base64-encoded and lists its key in a new `binary` field of the answer to `/agent/resolve`, and the agent writes the decoded file in `secrets/<KEY>`. Needs agent 0.12.0 or later: for an older agent, the deploy is refused with a message that names the key and the version, rather than letting it write base64 text where the application expects a file. The other fields, and every other provider, work with any agent that supports secret references.


### Fixed
- **A secret set with `${VAR:?message}` was shown in clear** on a Git stack's container page, instead of masked. The controller masks a Git stack's environment variables by recognising the ones the compose file sets through a `${...}` or `$VAR` reference, and it only knew the plain `${VAR}` and `$VAR`. It missed every form with an operator after the name: `${VAR:?VAR must be set}` (the usual way to require a secret), `${VAR?msg}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:+x}` and `${VAR+x}`. All of them are masked now. The list is recorded at each successful deploy, so **redeploy an affected stack** (**Deploy now**) for its values to be masked; until then the page still shows them. Nothing about the secret itself changed: it was only displayed.

## [0.22.1] - 2026-12-01

### Security
- The image is built with Go 1.27.4 instead of 1.27.2. Go 1.27.4 carries twelve security fixes, one of them in the standard library the controller's HTTP server is built on: an HTTP/1 server crash caused by a race in `net/http`'s `MaxBytesReader` header handling. The other eleven concern the toolchain at build time, mostly around cgo. See the [Go 1.27.4 announcement](https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM/m/KsU1KfWgAQAJ).
- The image is built on Alpine 3.24.4 instead of 3.24.2, which brings the package security updates of 3.24.3 and 3.24.4. The openssh advisory of 3.24.4 concerns `openssh-server`, which the image does not install (it only ships the client, for `git`).

## [0.22.0] - 2026-11-19

### Added
- **Infisical as a secret provider.** A Git stack's `secrets.refs.yaml` can read from Infisical, the cloud service or a self-hosted instance: `ref+infisical://<project id>/<environment>[/<folder>]#/<secret name>`. A connection (**Settings → Secret providers → Infisical**) holds the site URL (and a CA certificate for a private CA) and, optionally, default credentials: a machine identity access token, or a Universal Auth client ID and secret, which the controller logs in with and renews by itself. **Test** logs in and asks Infisical for the identity's own details, without reading a secret. [Path rules](https://wharf.forgelab.me/guide/path-rules) apply to `<project id>/<environment>/<folder>`. Needs agent 0.5.0 or later, like the other providers.

## [0.21.0] - 2026-11-04

### Added
- **Single-use enrollment token.** An admin can generate one on the Hosts page (**Generate an enrollment token**); it is valid for one hour, stored only as a hash, shown once inside the `docker run` command (`--enrollment-token`). An agent that presents a valid token is approved automatically, with no manual click; an invalid or already used token is refused (401). An agent the controller already knows ignores it. `WHARF_REQUIRE_ENROLLMENT_TOKEN=true` makes the token mandatory for any new agent.
- **Certificate rotation.** `POST /agent/rotate` lets an approved agent switch to a new certificate without being re-approved. The controller accepts the old and the new fingerprint until the new one is first used, then drops the old one, so an interruption never locks an agent out. Needs agent 0.10.0, which rotates its certificate once it is older than 90 days; older agents keep working unchanged.

### Security
- **Enrollment events are in the audit log** (category *Hosts*): `host.approve` when an enrollment token approves an agent, `host.rotate_cert` when an agent announces a new certificate, `host.purge_pending` when expired pending agents are removed, `host.enroll_refused` when an enrollment is refused (bad or missing token, too many pending), at most one entry per reason every 5 minutes so a flood on the agent port cannot fill the log. Generating a token (`host.enrollment_token`) was already recorded.
- **A host that is not approved can no longer use the agent channel.** Until now only the interface kept a pending host from being offered as a deployment target; the protocol itself accepted any pinned certificate. Commands, deployment results, decryption, secret references, backup reports and the tunnel now answer 403 until an admin approves the host.
- **Pending enrollments expire and are capped.** A pending agent is removed after `WHARF_PENDING_TTL` (default 24h, `0` to keep them) and no more than `WHARF_MAX_PENDING` (default 50, `0` for no limit) can wait at once; beyond that, enrollment answers 429. An agent that is still running when its pending entry is removed enrolls again and appears as a new pending entry.

## [0.20.6] - 2026-10-13

### Security
- The image is built with Go 1.27.2 instead of 1.27.1, which fixes three denial-of-service issues in the standard library (CVE-2026-78667 in `net/http`, CVE-2026-78669 in `net/http`'s HTTP/2 and CVE-2026-97031 in `crypto/tls`), and ships `pcre2` 10.49 (CVE-2026-103111, an out-of-bounds write).

### Changed
- Updated the database driver `modernc.org/sqlite` (v1.59.0 → v1.60.1, with `modernc.org/libc` v1.75.7 → v1.77.1). SQLite itself stays at 3.53.4. A fault while reading the shared-memory file of a database in WAL mode no longer crashes the controller: the query fails and the connection stays usable. Binding the parameters of a statement is no longer quadratic.

## [0.20.5] - 2026-10-13

### Changed
- Opening or downloading a file of more than 6 MiB from a volume's browser now ends with a clear message (`file too large to read here`) instead of a dropped connection, because the agent checks the size before reading the file. This needs the agent fix that comes with it (it also stops the agent's memory from growing until the host runs out): update the agents.

## [0.20.4] - 2026-10-07

### Changed
- Checkboxes use the interface's colours instead of the browser's blue: a teal tick, a dash for a stack that is only partly ticked, a clearer hover and focus. The switches are unchanged.

## [0.20.3] - 2026-10-07

### Changed
- The volume tree of a backup job no longer lists Compose's own labels (`com.docker.compose.config-hash` and the others under `com.docker.compose.`), which are bookkeeping, not something to choose volumes by. They still count for the stack of a volume.

## [0.20.2] - 2026-10-07

### Changed
- Volume backups now need agent 0.9.1 or later, not 0.9.0. Agent 0.9.0 backs up volumes but does not report their labels, so the stacks and label rules of a job (0.20.1) selected nothing on it, and a job that mixed a stack with ticked volumes backed up only the ticked ones without saying so. A host on an older agent is now refused with a message that says to update it.

## [0.20.1] - 2026-10-07

### Added
- **A backup job chooses its volumes in a tree.** The host's stacks are listed with their volumes (a stack is the Compose project of a volume): tick a stack to take all its volumes, now and later; tick volumes one by one; or add label rules (`wharf.backup` for any value, `wharf.backup=nightly` for one; a volume that matches any line is taken). Unticking a volume under a ticked stack leaves it out of that job, whatever else selects it. A live preview lists what the job covers and why, and the volumes are worked out again at every run, so a volume created with a matching label is backed up without touching the job. A job that selects no volume at that moment fails with a clear error instead of succeeding empty, and a restore also offers volumes that were backed up and have since been removed. Needs agent 0.9.0, which reports the volumes' labels.

## [0.20.0] - 2026-10-07

### Added
- **Volume backups.** Named Docker volumes are copied to a SMB (CIFS) share, on a cron schedule or with **Back up now**, into an encrypted, deduplicated [restic](https://restic.net) repository: one repository per host, one snapshot per volume. **Settings → Backup destinations** holds the share (the share password and the generated repository password are write-only; an administrator can reveal the repository password, which is audited); **Backups** holds the jobs (host, volumes, schedule, a consistency mode, a retention rule), the history of runs and the restore. A job can copy while the containers run, or stop the containers that use the volumes and start them again (also when the backup fails). Retention keeps the last N and/or N daily, weekly or monthly snapshots of each volume and never removes everything. A restore goes into a **new** volume, never over the original. A failed run sends a notification, and every start is in the audit log (category `volume_backup`, user `backup-schedule` for a scheduled run). It needs agent 0.9.0 or later; the repository is created explicitly, once per host, from the job's page. Wharf remembers whether each host's repository exists (from a test, an initialization or a run): the job's page shows it, hides the initialize button once it is there, and blocks backups and restores, with a clear message and the way out, while it is known to be missing.

## [0.19.1] - 2026-10-04

### Fixed
- Times in the interface are now shown in the browser's own time zone instead of UTC. The controller stores and renders them in UTC, so the audit log, the deployments on the dashboard, a stack's history and the hosts' "Last seen" were hours off for anyone not on UTC. The column header names the zone (for example `(EDT)`, with the full name as a tooltip), and the original UTC value is kept as the tooltip of each time. The container's own log, which has no time zone, stays in UTC: set `TZ` on the container to change it. A container's, an image's and a volume's own "Created" date come from Docker and are unchanged.

## [0.19.0] - 2026-10-03

### Added
- **A health check for the controller.** `GET /healthz`, on the UI ports and without a login, answers `200 ok` when the main database and the secrets store both respond and `503 unhealthy` when one does not, and says nothing more: no version, no name of what failed (the cause goes to the log, at most once a minute). The image has a `HEALTHCHECK` on it, so `docker ps` shows `(healthy)` or `(unhealthy)`, and a monitoring tool can probe it from outside, which is the only way to learn that the controller itself is down: its notifications stop with it.

## [0.18.3] - 2026-10-03

### Added
- **The audit log now records the deployments Wharf starts by itself.** A deploy started by a new commit on a polling stack is `stack.deploy_polling` (user `polling`, with the short commit), and one started by an image policy set to auto is `stack.image_update_auto` (user `auto-update`, with the service, image and short digest). Until now only the stack's deployment history showed them, so a stack redeployed at night by an automatic update left nothing in the audit. Only a deploy that was actually queued is logged.

## [0.18.2] - 2026-10-02

### Added
- **`{stack}` in the path of a reference.** The controller puts the id of the stack that deploys in its place, so one `secrets.refs.yaml` serves a stack on each server: `ref+bws://homelab/{stack}_PIHOLE#/value` reads `homelab/dnsweaver-1_PIHOLE` for the stack `dnsweaver-1` and `homelab/dnsweaver-2_PIHOLE` for `dnsweaver-2`. It only saves writing the id: path rules and allowed paths are checked on the resulting path, and an error shows that path. It works in the path only; any other text between braces, or `{stack}` after `#/`, is refused when the file is read.

## [0.18.1] - 2026-10-02

### Fixed
- When Wharf could not reach Bitwarden, the connection test only said `bws: error sending request for url (…)`, which does not say why. The error now gives the whole chain of causes that `bws` prints, such as `client error (Connect): dns error: failed to lookup address information`, so a DNS problem, a refused connection or a certificate error can be told apart.

## [0.18.0] - 2026-10-02

### Added
- **Bitwarden Secrets Manager** as a secret provider: `ref+bws://<project>/<secret key>#/value` (or `#/note`). Wharf reads it through Bitwarden's own `bws` tool, whose licence does not allow bundling it, so the controller downloads the pinned release (checked against its SHA-256) into the cache volume, only when an administrator asks and after showing the licence. A connection takes a machine account's access token and a region (US, EU or a custom server). If two projects share a name, or two secrets share a key, the reference fails instead of picking one.
- **Path rules** on a secret connection, for OpenBao / Vault and Bitwarden: one rule per line, applied to every stack that uses the connection, so no path has to be typed stack by stack. `{stack}` stands for the stack's id and `*` for any characters inside one segment: `secret/{stack}` gives each stack its own folder, `{stack}` a Bitwarden project per stack, `homelab/{stack}_*` the secrets named after the stack in a shared project. A rule that would let one stack read another's secrets, such as `{stack}-*`, is refused when saved.
  - When a connection has rules, a stack's allowed paths become optional extra paths added to them, and `*` is refused there. A connection without rules behaves as before.
  - The paths box of a stack's attachment form says which it is: "Extra paths (optional)" with the rules it adds to, or "Allowed paths" when it is required.
  - The Secret providers list shows each connection's rules and its address (Bitwarden's server included), and has an Edit button.
  - A new documentation page, [Path rules](https://wharf.forgelab.me/guide/path-rules), has the syntax, the stack id, worked examples and the refused rules; the connection form and the attachment form link to it.

## [0.17.2] - 2026-10-02

### Changed
- On the containers list, an image's freshness is now a small dot before its name (green: up to date, amber: update available) instead of a badge with words, with a legend under the table. The vulnerability badges are behind a new **Vulnerabilities** switch in the toolbar, off by default and remembered by the browser; the search still finds them.
- In the Images panel of a stack, the Applied and Latest columns and the last one now share one two-line layout: the image name, or the Apply button, on the first line, and the vulnerability badge, or the "Update available" badge under the button, on the second. They used to sit at different heights from one column to the next.
- The **Tools** and **Settings** groups of the sidebar are folded by default, which takes the menu from 17 links to 7. A group opens with a click and your browser remembers it; on one of its own pages the group is open, so the current page's entry is always shown. Settings is also reordered by theme: Users, Authentication; Git connections, Registry, Secret providers; Vulnerability scanning, Notifications; Audit log, Backup & Restore.

## [0.17.1] - 2026-10-01

### Fixed
- On the stacks list, the network and disk figures flickered between their value and "…". The controller keeps a measure for 3 seconds and the page asks every 5, so when a measure took a moment, or a second tab was open, the page was served the same measure twice and could not compute a rate from it. A measure it has already seen is now ignored: the figures stay, and the curves no longer get a duplicate point. The rates are also computed over the time the figures came back rather than the time they were asked for, which matters when the engine is slow.

## [0.17.0] - 2026-10-01

### Added
- The stacks list is now an overview with live figures. Each stack is one row: its host, its state (running 3/3, partial, stopped, failed, deploying), its trigger, the worst vulnerability of its images, and its CPU, memory, network and disk. A row unfolds into one card per container with its image, vulnerabilities, ports, volumes and four live curves; a stack with nothing running keeps its cards, greyed. Rows are folded by default and what you unfolded is remembered by the browser. Figures refresh every 5 seconds while the tab is visible, and the hosts are measured once however many pages are open. It needs agent 0.7.0 on the host; an older agent shows an "update the agent" note instead. There is no history: the curves fill in while the page is open.

### Changed
- The stacks list no longer has a "Last status" and a "Last sha" column: the state column replaces them (the last deployment's status is its tooltip), and the commit a polling stack last saw is on its own page.

## [0.16.0] - 2026-10-01

### Added
- A **Topology** panel on the stack page and on the host page draws the containers, volumes and networks as a graph. On a stack: its sources (Git repository, secret providers, local secrets, image policies), the stack, its containers with their image and worst vulnerability, and the volumes and network they use. On a host: its containers grouped by stack, one table each with the image, the worst vulnerability, the networks (colored, with a legend saying which stacks each one links) and the volumes of every container, and what Wharf does not manage in a group of its own. It uses what agents already report, so no agent update is needed. Only Docker volumes appear: a bind mount is not drawn.

## [0.15.4] - 2026-09-30

### Security
- Every redirect that carries a banner or a toast now refuses a target that leaves the site (one starting with `//` or a backslash) and goes to `/` instead. No such target could be built from a request today: they all start with a fixed path. This is a guard for the day one could, and it answers CodeQL's "open URL redirect" finding.

## [0.15.3] - 2026-09-30

### Security
- The image is built on Alpine 3.24.2 instead of 3.24.1, which brings OpenSSL 3.5.8 (CVE-2026-14456 in `libcrypto3` and `libssl3`).

## [0.15.2] - 2026-09-30

### Fixed
- The image is built on Alpine 3.24.2 instead of 3.24.1, which brings OpenSSL 3.5.8 (CVE-2026-14456 in `libcrypto3` and `libssl3`).

### Fixed
- With several hosts connected, a host's state (containers, images, volumes, networks) could fail to be stored with `database is locked`, and stayed stale until its next push. Each agent resent its whole state every 45 seconds and on every Docker event, and every push rewrote every table even when nothing had changed, so the hosts queued for SQLite's single writer for nothing. Now only a table that actually changed is written, and a write that finds the database busy is retried a few times before giving up.

## [0.15.1] - 2026-09-30

### Changed
- Same code as 0.15.0, whose image was never published: its CI run failed on a test that depended on the order of a map. The test is fixed.

## [0.15.0] - 2026-09-30

### Added
- Optional vulnerability scanning (Settings → Vulnerability scanning, admin only, off by default) with **Trivy** or **Grype**, one at a time. The controller reads each image straight from its registry, by digest, for the platform of the host that runs it: nothing is pulled onto a host. It scans every image a container runs on any host, managed by Wharf or not, and, for each image policy, the applied digest and the one an update would bring. Results show as badges next to images (Containers, a container's page, Images, and a stack's Images panel, applied against latest) and open a findings page: severity, package, installed and fixed-in version, filterable to what has a fix. Counts are per distinct vulnerability. An image the scanner could not read (no operating system detected) shows "nothing detected", never "clean"; a failed scan (wrong registry password, unreachable registry) shows "scan failed" with the reason, and is retried on the next pass.
- The scanner is downloaded when scanning is turned on, not shipped in the image: a pinned release whose SHA-256 is verified before it is ever run (Trivy 0.74.0, Grype 0.119.0), stored with its database (about 1.4 GB for Trivy, 2.8 GB for Grype) in a new `/cache` volume, after checking that the free space is enough. It runs without a shell, with a minimal environment and a time limit per image; registry credentials (Settings → Registry) reach it through its environment, never its command line. A full pass with a database refresh runs every six hours; **Scan now**, **Update database** and **Delete scanner data** are available, and each action is recorded in the audit log (`scan.*`).
- Container-to-image links are exact: the controller now keeps the image id each container runs, each image's registry digest and each host's CPU architecture, all reported by agent 0.6.0 (an older agent's containers show "update agent" instead of a scan).

## [0.14.1] - 2026-09-29

### Fixed
- The Hosts table overflowed its card once fingerprints were real length (they have no break point), pushing the Address field out of view. A fingerprint now wraps inside its cell.

## [0.14.0] - 2026-09-29

### Added
- An optional `secrets.refs.yaml` for Git stacks, listing exactly which variables a stack gets and where each value comes from (`KEY: ref+<scheme>://<path>#/<field>`). When present it is the only source, so keys of `secrets.enc.yaml` that no reference picks up are not deployed (the deployment output names them, never their values). Literal values and query strings are refused, and a single unresolvable reference fails the deploy, listing every failing key. Stacks without the file behave exactly as before. Two schemes: `ref+sops://secrets.enc.yaml#/KEY` reads the stack's own encrypted file (and allows renaming a key), `ref+vault://<mount>/<path>#/<field>` reads from OpenBao or HashiCorp Vault.
- Secret providers (Settings, admin only): shared connections to an OpenBao / Vault server (KV v1 or v2, token or AppRole login, optional namespace and private CA), with a **Test** button. A connection holds the address and optional default credentials; credentials are write-only and kept in the controller's isolated key store. A Git stack's page gets a **Secret references** panel to attach one, as is, with credentials of the stack's own (the address stays inherited), or as a connection of its own, plus the **allowed paths** it may read (required, compared by whole path segments: a reference outside them fails the deploy without reaching the server). A connection still used by a stack cannot be deleted. The reference never carries an address or credentials, redirects are not followed, and an AppRole login is cached per identity so two stacks never share a token.
- Resolution is recorded in the audit log (`secrets.resolve` / `secrets.resolve_failed`, variable names and connection only, never a value). A stack with a secret connection is refused, with a clear message, on an agent older than 0.5.0 instead of deploying with empty variables; the agent side is in the agent's changelog.

### Changed
- "Encrypt secrets" moved out of Settings into a new **Tools** section of the sidebar: it is a stateless utility, not a setting.

## [0.13.1] - 2026-09-28

### Security
- Bumped `golang.org/x/crypto` (v0.55.0 → v0.57.0), fixing two SSH denial-of-service issues (CVE-2026-78662, CVE-2026-56855) in the library used for Git deploy keys.
- Bumped `github.com/go-jose/go-jose/v4` (v4.1.4 → v4.1.5), used by the OIDC/SSO login path, fixing several hardening issues (panics on malformed input, a JSON parsing DoS, JWT validation bypass edge cases).

## [0.13.0] - 2026-09-28

### Added
- A manual secrets-encrypt helper (`/tools/secrets`, admin only) for a Git stack's `secrets.enc.yaml`: paste or upload a flat `KEY: value` document, pick a public key (an existing stack's, via a dropdown, or pasted directly), and get back ciphertext to copy or download — plain age (armored, safe to copy/display as text) or real SOPS (age backend), without installing either CLI locally. SOPS output is produced by the real `sops` binary, now bundled in the image, rather than a hand-rolled encoder, so it's byte-for-byte what `sops` itself would write (real MAC included) — encryption only ever needs the recipient's public key, so this never involves a private key, and that key is validated as a real `age1...` recipient before it's ever used. Nothing typed or uploaded here is ever stored; it's a stateless utility, not a second way to manage a stack's own secrets. A stack's own page links straight into it with that stack's public key already filled in (`?stack=<id>`), instead of a copy-paste round trip.

### Fixed
- Every `<input type=file>` in the app (backup restore, the volume browser upload, and this new page) rendered the browser's own light-themed default control regardless of the rest of the page's theme. Restyled globally to match every other field.

## [0.12.0] - 2026-09-21

### Added
- The container detail page's Overview now shows the actual image id the container was created from (`docker inspect`'s own `.Image`, not the reference string), truncated the same way `/images` already shows an image's own id — a direct way to tell whether a running container is still on the image `/images` lists as current, or on one that's since gone dangling underneath it.

### Fixed
- `/images`' "Used by" (and the "unused" flag "Clean up unused" relies on) never matched a container against its own image when the compose file referenced it fully-qualified (e.g. `docker.io/library/traefik:latest`) — Docker's own `docker images` always shows the short form for an official/single-namespace image, `docker ps` preserves whichever form created the container, and a naive string comparison between the two never matched. Found on a real host: a running `traefik` container's image always showed "unused".

## [0.11.0] - 2026-09-21

### Added
- A "Remove" action on `/containers` and a container's own detail page, for a stopped container Wharf didn't deploy (e.g. something left over from Portainer, sharing the same compose-project label convention). Refuses to run on anything still running or on a container that belongs to a stack Wharf actually manages — that one goes through undeploy instead, so its whole stack comes down together rather than one container at a time.

### Fixed
- The "Stack" column on `/containers` linked to `/stacks/{label}` for any compose-project label it saw, including ones from another tool like Portainer that Wharf never created a stack for — a 404. It now only links when that id is an actual Wharf-managed stack, and shows the label as plain text otherwise.

## [0.10.1] - 2026-09-20

### Added
- Sign-in and sign-out are now recorded in the audit log (`auth.login`/`auth.logout`, both local and SSO), under a new "Sign-in / sign-out" retention category.

## [0.10.0] - 2026-09-20

### Added
- Configurable retention for the audit log, per category (containers, stacks, hosts, users, Git connections, registry credentials, SSO, images, volumes, networks, notifications, backup) rather than one blanket setting — a new panel on `/audit-log` with a days-to-keep field per category, `0`/blank meaning forever (the default until set otherwise). Checked once a day; a category never touched keeps every entry indefinitely.

## [0.9.0] - 2026-09-20

### Added
- Webhook notifications (Slack, Discord, ntfy, or a generic JSON POST) for the events worth knowing about without staring at the UI: a deployment failing (fires immediately), an enrolled agent going dark, an agent falling behind on updates, or a newer controller version becoming available (the last three checked every 5 minutes, debounced so a routine restart's brief reconnect gap doesn't spam a disconnect alert — each notifies once when the condition starts, and resets once it clears). Configurable at `/settings/notifications`, with a "Send test" button that exercises the exact same send path as a real event. The webhook URL is treated as a credential (stored in the secrets custodian, never shown again once saved, never written to the audit log).

## [0.8.0] - 2026-09-19

### Added
- Encrypted backup/restore (`/settings/backup`, admin only). A backup is a consistent snapshot (SQLite `VACUUM INTO`, safe against the live WAL) of both databases plus the controller's own TLS identity — without the identity, restoring onto a new box would force every already-enrolled agent to be re-pointed at a new fingerprint. Optional passphrase encryption reuses `age`'s scrypt mode, the same library already used for every stack's secrets. A restore is staged, never applied hot: the uploaded file is validated and set aside, and only takes effect on the controller's next restart, before anything opens a database or binds the TLS identity. The previous data is never deleted, only renamed aside with a timestamp suffix.

## [0.7.0] - 2026-09-19

### Added
- Append-only audit log (`/audit-log`, admin only) recording who did what across roughly thirty mutating actions — container restart/stop, stack lifecycle (create/deploy/undeploy/delete/rename/trigger/image policy/secrets), hosts (approve/reject/rename/address), users, Git connections, registry credentials, OIDC configuration, and the volume file browser. Never records a secret, password, or token value, only that the action happened. Client-side filter by user, action, or target.

## [0.6.0] - 2026-09-19

### Added
- Full-page container logs view (`/containers/{id}/logs`, linked from the container detail page) with a configurable tail size (100 to 2000 lines, or all), a client-side search filter, auto-refresh every 5 seconds (only re-scrolls to the bottom if you were already there), and a download link. The agent's `docker logs --tail` is now controller-configurable per request instead of a hardcoded 200.

## [0.5.0] - 2026-09-18

### Changed
- The one-shot "this succeeded" toast moved from bottom-right to top-right (clear of the topbar), and is now shown for every mutating action that previously redirected silently — bulk image/volume/network deletion, host approve/reject, stack create/deploy/undeploy/delete/rename/trigger/image-policy changes, user management, Git connections, registry credentials, OIDC configuration, and the volume file browser's rename/delete/upload/save.

### Fixed
- A redirect whose target already carried its own query string (a volume browser path, a bulk-delete `?refreshing=1`) could end up with a malformed URL — `?path=foo?error=bar` instead of two separate parameters, breaking both the error message and the path itself. Every redirect helper now composes query strings through one shared, correct helper.

## [0.4.0] - 2026-09-18

### Added
- Version-available detection for both the controller and its agents, checked every 6 hours against the real GitHub tags (not a formal Release object, which this project doesn't publish). A badge next to the version number in the sidebar links straight to the corresponding GitHub release page when the controller itself is behind. Each connected agent now reports its own version on every state push, shown as a column on `/hosts` with the same "update available" badge per host.

## [0.3.0] - 2026-09-18

### Added
- A toast now confirms a container restart/stop instead of leaving the page to redirect silently — by the time the redirect lands, the agent has already finished the action, so this is the only visible confirmation it happened at all.

### Fixed
- Restarting or stopping a container from the containers *list* page no longer drags you into that container's detail page — the redirect now goes back to wherever the click actually came from.

## [0.2.0] - 2026-09-17

### Added
- A stack's trigger mode (manual/webhook/polling) can now be changed after creation, not just chosen once at creation time (`POST /stacks/{id}/trigger`, Git stacks only). Switching to `polling` without an existing schedule defaults to `*/15 * * * *`, immediately editable. Switching to `webhook` without an existing secret generates one. A value already set from a previous stint in that mode is preserved rather than regenerated.
- Favicon on the controller UI (previously missing entirely — every page fell back to a 404 `/favicon.ico` request).

### Fixed
- Leaving polling mode now actually deregisters the stack's cron entry — previously, switching a stack to manual/webhook left its old schedule running underneath, invisible from the UI.

## [0.1.0] - 2026-09-16

Initial public release.
