# Install CertLocker

Deploy CertLocker on two Ubuntu servers. Choose **GENERIC** in Trust if you already have both servers, including cloud instances reachable over the internet. Choose **GCP** if you want the installer to create two Google Cloud VMs in your project.

## Self hosted delivery format

CertLocker is delivered as **versioned container images with an automated installer** for deployment in the customer's own infrastructure. The installer is supplied through this Git repository and run using `./uncloudctl`. It prepares the two Ubuntu hosts and deploys the application and supporting services as Docker containers. The [release manifest](releases/current.json) identifies the exact CertLocker application image digests included in each release.

CertLocker application images are pulled from GitHub Container Registry (`ghcr.io`). Trust's **Install setup** supplies the deployment configuration and release-image access credentials, so the customer does not need a personal GitHub account or registry token. Installation requires outbound access to the registry and the other services listed in the [prerequisites](docs/PREREQUISITES.md).

## Start in Trust

1. Sign in as a super user. Select your display name in the header, then **User Details → Install setup**. [Open Trust](https://trust.certlocker.io)
2. Name the installation and select **GENERIC** or **GCP**. Enter the DNS zone, service URLs, administrator details and SMTP settings. For GENERIC, enter both servers’ SSH IPv4 addresses and an identity authorized on both. For GCP, leave the SSH fields blank to generate a provisioning key.
3. Copy the **account ID** and **deployment token** from the final screen. The installer prompts for both and retrieves the configuration and release-image credentials from Trust. New Install setup tokens default to four hours. [Prerequisites and wizard screenshots](docs/PREREQUISITES.md)

On the workstation that will run the install, clone the repository:

```sh
git clone https://github.com/certlocker-io/certlocker-install.git
cd certlocker-install
```

## Install on two existing servers

Use two dedicated Ubuntu 24.04 amd64 hosts with public or private IPv4 addresses. We recommend 8 GiB RAM per host. Before running the installer, allow these connections in your cloud security groups and any upstream firewall:

| Source | Destination | Allow |
| --- | --- | --- |
| Installer workstation | Both servers | TCP **22** for SSH and TCP **80** and **443** for web checks |
| Application clients or your load balancer | Both servers | TCP **80** (HTTP) and **443** (HTTPS) |
| Each server | The other server | UDP **51820** in both directions for the private mesh |

Enter the client or load-balancer source ranges in **Ingress IPv4 networks** in Trust so the host firewall allows the same traffic. Point your application DNS names at your ingress. For public access from arbitrary clients, a public load balancer can forward to the two hosts from its scoped source addresses. [Network checklist](docs/PREREQUISITES.md#bare-metal-network-checklist)

```sh
./uncloudctl bare-metal
```

For a readiness check before installing, run `./uncloudctl bare-metal COMPANY --preflight-only`. Replace `COMPANY` with your installation name. [Existing-server installation guide](docs/INSTALLATION.md#install-on-existing-machines)

## Create two Google Cloud VMs

Use a billed Google Cloud project with Compute Engine enabled and one free VPC network slot. Run the wizard, sign in to Google, select the project, and choose the two VM zones and sizes. The installer creates the infrastructure, deploys the application and verifies both servers. [Google Cloud prerequisites](docs/PREREQUISITES.md)

```sh
./uncloudctl up
```

## After installation

Keep the installer checkout and its controller state for maintenance. Use the front-office, backoffice and Grafana URLs from your site configuration. Backoffice UI and API access is restricted to the configured VPN addresses and the CertLocker addresses `195.184.243.253`, `185.88.1.113`, and `88.81.117.228`. Private network connections require an allowed VPN address too. Cloudflare traffic uses the verified visitor IP; other public requests receive 403. Grafana access is restricted to the allowed monitoring sources.

New installations use a dedicated `cl-terminal` account with a separate SSH key, no sudo rights and no pre-issued Terminal token. Create a short-lived Terminal token in Trust when needed. The installer's privileged SSH identity stays in operator Trust. DataService uses `certlocker_app` for its schema and migrations. The PostgreSQL exporter uses `certlocker_monitor` with `pg_monitor`.

Optional installation notifications require a configured Google Chat destination. Set `CERTLOCKER_GOOGLE_CHAT_WEBHOOK_SECRET_NAME` to an authorized Trust record to enable them.

New installations include the VPN policy. For existing installations, pull the latest installer and run `./uncloudctl update COMPANY` to apply the HAProxy configuration on both nodes, even when application images have not changed. Existing customer VPN entries are retained. The rolling image update does not replace existing host or database accounts. For older sites, review and revoke any legacy Terminal tokens, rotate the provisioning key after verifying an independent management login, and schedule a backed-up migration of database ownership before switching logins.

| Task | Command |
| --- | --- |
| Check an interrupted Google installation | `./uncloudctl check --config uncloud/environments/COMPANY.json`, then follow the reported recovery command |
| Continue an interrupted existing-server installation | `./uncloudctl bare-metal COMPANY --continue` |
| Preview an application update on either platform | Pull the latest installer, then run `./uncloudctl update COMPANY --plan` |
| Apply the application update | `./uncloudctl update COMPANY` |

The **1.1.40** deployment manifest selects the tested **8 December 2026** builds: Trust and customer UI **1.1.40**, Backoffice UI **1.1.36**, and HAProxy **3.4.9**. The [release manifest](releases/current.json) identifies the exact application image digests shipped with this checkout. The installer verifies its checksum and preserves the selected build for retries. For removal, follow the procedure for your platform. [Update and removal instructions](docs/INSTALLATION.md)
