# Install CertLocker

Deploy CertLocker on two Ubuntu servers. Choose **GENERIC** in Trust if you already have both servers, including cloud instances reachable over the internet. Choose **GCP** if you want the installer to create two Google Cloud VMs in your project.

| Your task | Where to start |
| --- | --- |
| Prepare a new site | [Gather the settings](#before-you-start) and [create the installation in Trust](#start-in-trust) |
| Use your own machines | [Check connectivity and install](#install-on-two-existing-servers) |
| Provision on Google Cloud | [Create two Google Cloud VMs](#create-two-google-cloud-vms) |
| Verify the site | [First sign-in and access checks](#first-sign-in-and-access-checks) |
| Recover or upgrade | [Resume setup](#if-setup-stops) or [update the pair](#update-an-installed-pair) |

## What gets installed

CertLocker is delivered as **versioned container images with an automated installer** for deployment in the customer's own infrastructure. The installer is supplied through this Git repository and run using `./uncloudctl`. It prepares the two Ubuntu hosts and deploys the application and supporting services as Docker containers. The [release manifest](releases/current.json) identifies the exact CertLocker application image digests included in each release.

CertLocker application images are pulled from GitHub Container Registry (`ghcr.io`). Trust's **Install setup** supplies the deployment configuration and release-image access credentials, so the customer does not need a personal GitHub account or registry token. Installation requires outbound access to the registry and the other services listed in the [prerequisites](docs/PREREQUISITES.md).

## Before you start

Run the installer from a macOS or Linux workstation you can keep for future maintenance. Have Git and OpenSSH available. On macOS, start Docker Desktop for the packaged controller. On Linux, follow any prompts to prepare controller tools. Use the same checkout for retries and updates.

The examples below use `north-site`. Replace it with the install name you choose in Trust. For a site in `example.org`, collect the following settings.

| Setting | Example or requirement |
| --- | --- |
| Site URLs | `https://app.example.org`, `https://admin.example.org` and `https://grafana.example.org`. Use three distinct names one level below the zone. |
| DNS and TLS | A Cloudflare zone with a user API token scoped to DNS Edit and Zone Read. Default GCP public routing also needs Cloudflare Load Balancing and permissions for pools, monitors and load balancers. |
| Administrator | A display name, account domain and mailbox you can access for the sign-in code. Set an initial password in Trust or use the hidden installer prompt. |
| Email | SMTP host, port, authentication and TLS mode. Test the relay from a network that can reach it. A successful SMTP test checks connectivity and authentication. Verify actual delivery at first sign-in. |
| Administrative access | The individual IPv4 egress addresses that CertLocker will see when administrators connect through your VPN. Enter each address separately. The installer stores these as `/32` entries. |
| Application ingress | The client or load-balancer networks allowed to reach ports 80 and 443 on both servers. This setting alone does not grant Backoffice access. |

See the [prerequisites and screenshots](docs/PREREQUISITES.md) for outbound connectivity, Cloudflare permissions, the bundled mail sender's certificate trust settings and example wizard screens.

## Start in Trust

1. Sign in as a super user. Select your display name in the header, then **User Details → Install setup**. [Open Trust](https://trust.certlocker.io)
2. Name the installation and select **GENERIC** or **GCP**. Enter the DNS zone, service URLs, administrator details and SMTP settings. For GENERIC, enter both servers’ SSH IPv4 addresses and an identity authorized on both. For GCP, leave the SSH fields blank to generate a provisioning key.
3. Select **Create**. Copy the **account ID** and **deployment token** from the final screen. The installer prompts for both and retrieves the configuration and release-image credentials from Trust. New Install setup tokens default to four hours. [Prerequisites and wizard screenshots](docs/PREREQUISITES.md)

Use the deployment token at the installer's hidden prompt. Keep it out of shell arguments, inventory files and tickets. For unattended runs, inject `CERTLOCKER_TOKEN` or `TRUST_TOKEN` from a secret manager and provide `CERTLOCKER_ACCOUNT_ID`. The deployment token authorizes installation tasks. Use the administrator password to sign in to the installed application.

Clone the repository on your workstation.

```sh
git clone https://github.com/certlocker-io/certlocker-install.git
cd certlocker-install
```

## Install on two existing servers

Use two dedicated Ubuntu 24.04 amd64 hosts with public or private IPv4 addresses. We recommend 8 GiB RAM per host. Confirm that each machine has a distinct machine ID. The same non-root provisioning user must have passwordless sudo and accept the supplied SSH key on both hosts. If the addresses are private, first connect your workstation to a network that routes to both hosts.

Configure your cloud security groups and upstream firewalls before running the installer.

| Source | Destination | Allow |
| --- | --- | --- |
| Installer workstation | Both servers | TCP **22** for SSH and TCP **80** and **443** for web checks |
| Application clients or your load balancer | Both servers | TCP **80** (HTTP) and **443** (HTTPS) |
| Each server | The other server | UDP **51820** in both directions for the private mesh |

Enter the client or load-balancer source ranges in **Ingress IPv4 networks** in Trust so the host firewall allows the same traffic. Point your application DNS names at your ingress. For public access from arbitrary clients, a public load balancer can forward to the two hosts from its scoped source addresses. [Network checklist](docs/PREREQUISITES.md#bare-metal-network-checklist)

Run the readiness check before installing. It checks SSH access, host identity and connectivity between the servers.

```sh
./uncloudctl bare-metal north-site --preflight-only
```

Once the check passes, run the installation with the same account and install name. Leave the workstation connected through the final verification.

```sh
./uncloudctl bare-metal north-site
```

The installer prepares the hosts, encrypted mesh, database pair, application services, TLS ingress and monitoring. If you need additional source addresses, `--ingress-cidr` accepts a client or load-balancer network and `--vpn-ip` accepts a single VPN egress IPv4 address. Repeat the flag for each additional entry. [Existing-server walkthrough](docs/INSTALLATION.md#install-on-existing-machines)

## Create two Google Cloud VMs

Use a billed Google Cloud project with Compute Engine enabled and one free VPC network slot. Run the wizard, sign in to Google, select the project, and choose the two VM zones and sizes. The installer creates the infrastructure, deploys the application and verifies both servers. [Google Cloud prerequisites](docs/PREREQUISITES.md)

```sh
./uncloudctl up
```

Choose two different zones in the selected project. The default per VM is `e2-standard-2` with 2 vCPUs, 8 GiB RAM and a 100 GiB boot disk. Review costs and quota before creating resources. The wizard saves the profile in `uncloud/environments/north-site.json`. Keep it for recovery and teardown.

## First sign-in and access checks

1. Wait until installation verification passes. Open the front-office URL, sign in with the initial administrator email and password, and enter the code delivered to that mailbox.
2. Connect through an allowed VPN and open the Backoffice URL. Confirm the login page loads. From outside the allowed sources, a request that reaches HAProxy should receive HTTP 403. An upstream firewall can block the connection earlier.
3. Open Grafana from an allowed monitoring source and check both servers. For a load balancer, use the **front-office hostname** and HTTPS path `/health/ready` on each origin. Keep browser session affinity enabled.

For example, replace these hostnames with your own. The first command should report 200 when the application is ready. Off VPN, the second should report 403 if it reaches HAProxy.

```sh
curl -sS -o /dev/null -w '%{http_code}\n' https://app.example.org/health/ready
curl -sS -o /dev/null -w '%{http_code}\n' https://admin.example.org/health/ready
```

## Access and credentials

Keep the installer checkout and its controller state for maintenance. Use the front-office, backoffice and Grafana URLs from your site configuration. Backoffice UI and API access is restricted to the configured VPN addresses and the CertLocker addresses `195.184.243.253`, `185.88.1.113`, and `88.81.117.228`. Private network connections require an allowed VPN address too. For connections from recognized Cloudflare networks, HAProxy uses the visitor IP supplied by Cloudflare. For other connections, HAProxy checks the direct source address. If a custom proxy hides client addresses, avoid allowlisting a source shared by all visitors. Grafana access is restricted to the allowed monitoring sources.

New installations use a dedicated `cl-terminal` account with a separate SSH key, no sudo rights and no pre-issued Terminal token. Create a short-lived Terminal token in Trust when needed. The installer's privileged SSH identity stays in operator Trust. DataService uses `certlocker_app` for its schema and migrations. The PostgreSQL exporter uses `certlocker_monitor` with `pg_monitor`.

Optional installation notifications require a configured Google Chat destination. Set `CERTLOCKER_GOOGLE_CHAT_WEBHOOK_SECRET_NAME` to an authorized Trust record to enable them.

## If setup stops

Keep the generated inventory (`inventory/uncloud/north-site/`), controller state and any Google profile in access-controlled storage. These files identify the installation. Back up application data and PostgreSQL separately.

| Symptom | Recovery |
| --- | --- |
| Token expired | In the issuing Trust account, open **Tokens** and check the installation group and configuration tokens. Renew expired tokens, then enter the group deployment token when prompted. |
| Existing-server installation interrupted | Correct the reported error. Run `./uncloudctl bare-metal north-site --continue` from the same checkout. For an already installed pair use `./uncloudctl bare-metal north-site --verify-only`. |
| Google Cloud installation interrupted | Run `./uncloudctl check --config uncloud/environments/north-site.json`. Follow its recommended command for the saved state. Check VPC quota if network creation failed. |
| Front office unavailable | Check the DNS target, outbound image pulls, certificate issuance and TCP 443 connectivity to each origin. Confirm that the health check uses the front-office hostname. |
| Backoffice returns 403 on VPN | Check the actual VPN egress address, split tunnelling and whether a load balancer changes the source seen at the origin. Keep the approved source list specific to administrators. |
| Sign-in code missing | Check the administrator address and spam folder, then verify relay connectivity, TLS mode and sender permissions. |

## Update an installed pair

Use the original checkout. Back up your data, check both origins are healthy and confirm you have a working management login. Preview the changes first.

```sh
git pull --ff-only
./uncloudctl update north-site --plan
```

Review the company, proposed image changes and HAProxy status. A policy update can be required even when all application images are current. When ready, apply it.

```sh
./uncloudctl update north-site
```

The updater rolls changes through one origin at a time. An API ownership handover can briefly interrupt requests. If a health check fails, fix the reported issue and rerun from the same checkout. Repeat the [access checks](#first-sign-in-and-access-checks) afterward.

The update retains existing customer VPN entries. It does not replace existing host or database accounts. For older sites, review and revoke legacy Terminal tokens, rotate the provisioning key after verifying an independent management login, and schedule a backed-up migration of database ownership before switching logins.

## Release and removal

The bundled [release manifest](releases/current.json) selects `prod_1.1.40` with Backoffice UI `1.1.36`. The installer verifies the manifest checksum and preserves the selected build for retries. The [ingress configuration](uncloud/ingress/compose.yaml.j2) pins the HAProxy image separately.

**Back up the database and application data before removal.** Existing-server uninstall removes the stack and data while leaving the machines in place. Google Cloud teardown can delete the VMs, disks, networking, DNS and Trust records. Follow the [platform-specific removal instructions](docs/INSTALLATION.md#remove-an-installation) and confirm the installation name before proceeding.
