<div align="center">

<img src="icons/fortiplug.svg" width="96" alt="FortiPlug logo">

# FortiPlug

**Power-user features for the FortiGate web GUI — as a Firefox extension.**

Copy the CLI config of filtered policies, copy & paste any policy, bulk-edit interfaces.

![Firefox](https://img.shields.io/badge/Firefox-115%2B-FF7139?logo=firefoxbrowser&logoColor=white)
![Manifest](https://img.shields.io/badge/Manifest-V2-informational)
![FortiOS](https://img.shields.io/badge/FortiOS-7.6-c8102e)
![No build step](https://img.shields.io/badge/build-none-success)
![Dependencies](https://img.shields.io/badge/dependencies-0-success)

[Features](#-features) · [Installation](#-installation) · [How to use](#-how-to-use) · [Configuration](#%EF%B8%8F-configuration) · [Troubleshooting](#-troubleshooting) · [Development](#-development)

</div>

---

## ✨ Features

| Feature | What it does | Where |
|---|---|---|
| 📋 **Copy filtered policies** | Copies the CLI config (`config firewall policy … end`) of every policy currently shown in the list — after search and filters — in GUI order. | FortiPlug button · `Alt+Shift+C` |
| 📑 **Copy / paste any policy** | Copy a policy and paste it above or below another one — also for policies with **multiple interfaces**, where the GUI's own paste is disabled. | Right-click a policy |
| 🔀 **Bulk edit interfaces** | Replace, add or remove **multiple** source / destination interfaces on many policies at once, with a live old → new preview. | FortiPlug button · right-click · `Alt+Shift+I` |
| ✏️ **Bulk rename policies** | Preview `Source-Destination_Description` names, exchange proposals by CSV, and download the results of confirmed renames. | FortiPlug button · right-click |
| 🛡️ **Check inbound VIP policies** | Audit the current VDOM for the approved scanner exception and inbound block rules. Copy or download CLI for missing coverage and incorrect order. | FortiPlug button · toolbar popup |
| 🛡️ **Check Outbound Policies** | Audit internal-to-WAN denies for SMB, directory services, threat ISDB destinations and the configured IP blocklist. Copy or download CLI for gaps. | FortiPlug button · toolbar popup |
| 🛡️ **DoS Policy Check** | Audit WAN DoS thresholds, logging, and quarantine, and generate ordered FortiOS CLI. | FortiPlug button · toolbar popup |
| **Connected device lookup** | View link-up ports, detected devices, ARP entries, and MAC vendors. | FortiPlug button · toolbar popup |
| 🩺 **Diagnose** | Shows what FortiPlug detects on the page (columns, IDs, selection, last right-click). | FortiPlug button |

All changes go through the FortiGate REST API using **your existing GUI session** — no API token, no stored credentials.

---

## 📦 Installation

### Option A — Temporary (quickest, for testing)

1. Download or clone this repository:
   ```sh
   git clone https://github.com/arumes31/fortiplug.git
   ```
2. In Firefox, open **`about:debugging#/runtime/this-firefox`**.
3. Click **Load Temporary Add-on…** and select **`manifest.json`** in the cloned folder.
4. Open (or reload) your FortiGate GUI.

> [!NOTE]
> Temporary add-ons are removed when Firefox restarts. To update after a `git pull`, click **Reload** next to FortiPlug on the same page, then reload the FortiGate tab.

### Option B — Permanent (signed, recommended)

Firefox release only installs signed extensions. Signing as *unlisted* is free and the extension is **not** published on the store.

1. Create API credentials at **[addons.mozilla.org → Developer Hub → Manage API Keys](https://addons.mozilla.org/developers/addon/api/key/)**.
2. Sign the extension from the repository folder:
   ```sh
   # Read the credentials from the environment so the secret stays out of shell history and process listings
   export WEB_EXT_API_KEY='<JWT issuer>'
   read -rs WEB_EXT_API_SECRET && export WEB_EXT_API_SECRET   # paste the JWT secret, then Enter
   npx web-ext sign --channel=unlisted
   ```
3. The signed `.xpi` is written to `web-ext-artifacts/`.
4. In Firefox, open **`about:addons`** → ⚙️ gear icon → **Install Add-on From File…** → select the `.xpi`.

### Option C — Permanent, unsigned (Developer Edition / Nightly / ESR only)

1. Open **`about:config`**, set **`xpinstall.signatures.required`** to **`false`**.
2. Package the folder as an `.xpi` (a zip with `manifest.json` at the root):
   ```sh
   npx web-ext build          # → web-ext-artifacts/fortiplug-<version>.zip
   ```
   or zip the contents manually and rename the file to `fortiplug.xpi`.
3. **`about:addons`** → ⚙️ → **Install Add-on From File…** → select the file.

### Pin the toolbar icon

Firefox hides new extension icons in the **Extensions menu** (🧩 puzzle piece, right of the address bar):

1. Click 🧩 → find **FortiPlug** → click its ⚙️ gear → **Pin to Toolbar**.
2. Clicking the icon opens the popup with **On this page** (runnable actions) and **Features** (full list with usage).

### Permissions

On install Firefox asks to *access your data for all websites*. FortiPlug needs this because FortiGates live on arbitrary hosts/IPs and ports. The script activates **only** on pages it recognises as a FortiGate GUI and does nothing elsewhere. It requests no remote resources and sends nothing anywhere except your own FortiGate.

---

## 🚀 How to use

### Policy ID column

When **Policy & Objects → Firewall Policy** opens, FortiPlug shows **ID** immediately after **Policy** on supported tables. If FortiGate ignores the automatic drag, FortiPlug can apply the order locally to the headers and rows. Use **FortiPlug → Set up policy ID column** to retry.

The **FortiPlug** logo button appears at the bottom right of every FortiGate page.

### 📋 Copy filtered policies

1. Filter the policy list as usual (search box, column filters, interface pair / sequence view).
2. Click **FortiPlug → Copy config of filtered policies** or press **`Alt+Shift+C`**.
3. FortiPlug scrolls through the list to collect every row (the GUI only renders what is visible), then fetches the config.
4. The result is copied to the clipboard and shown in a dialog with **Copy** and **Download** buttons.

```
config firewall policy
    edit 49
        set name "LAN-to-WAN"
        set srcintf "lan" "port3"
        set dstintf "wan1"
        ...
    next
end
```

The config comes from a configuration backup, so it matches `show` exactly. If your admin profile may not run backups, it is rebuilt from the REST API (a warning in the dialog tells you).

### 📑 Copy / paste any policy

1. **Right-click** a policy → **FortiPlug: Copy policy 49**.
2. **Right-click** the target policy → **FortiPlug: Paste 49 above X** or **… below X**.
3. FortiPlug creates the copy with a new ID, the name suffixed `_copy`, **disabled**, moves it into place and reloads the page.
4. Review the copy and enable it.

The copied policy survives page reloads, so you can also paste on **another FortiGate** — as long as the referenced interfaces and objects exist there. Pasting a policy that was copied on a different host asks for confirmation first.

### 🔀 Bulk edit interfaces

1. Select policies in the list (click / Ctrl+click) — or skip this and tick them in the dialog.
2. Open the dialog: **FortiPlug → Bulk edit source / destination interfaces**, right-click → **FortiPlug: Bulk edit interfaces…**, or **`Alt+Shift+I`**.
3. For **Source (From)** and **Destination (To)** pick a mode and tick one or more interfaces:

   | Mode | Result |
   |---|---|
   | Keep unchanged | Side is not touched |
   | Replace with | Interfaces become exactly the ticked ones |
   | Add | Ticked interfaces are added to the existing ones |
   | Remove | Ticked interfaces are removed |

4. Check the preview: old values are struck through, new values green, problems are flagged per policy.
5. Click **Apply to N policies** and confirm. Results are shown per policy; closing the dialog reloads the list.

> [!TIP]
> Interfaces that can't be used in policies — SD-WAN members, zone members, switch ports, aggregate members — are greyed out with the reason. `any` can't be combined with other interfaces.

---

### 🛡️ Check inbound VIP policies

The inbound and outbound checks look in the current VDOM for an address object, address group or address feed named `IP-Blocklist` or ending in `-IP-Blocklist`. When exactly one object matches, the generated CLI uses its configured name. Missing or ambiguous matches are reported for manual review.

1. Open **Policy & Objects → Firewall Policy**, then **FortiPlug → Check inbound VIP policies**. The audit reads the current VDOM’s complete IPv4 policy table regardless of GUI filters.
2. Review the findings for each inbound path. FortiPlug identifies WAN ingress from interface roles, SD-WAN membership, and IPv4 default routes. It uses existing enabled VIP or VIP-group policies to identify the destination interface for each VIP or virtual server. Both inbound VIP and outbound checks skip `LB-EXADM`, `SYSLOG-IF`, `LB-SSLVPN-DNS`, `LB-DNS`, WiFi SSIDs in Bridge or Mesh mode, and any policy zones containing those interfaces.
3. Copy or download the proposed FortiOS CLI and paste it in the audited VDOM. The scanner exception targets explicit VIPs. New denies use `dstaddr "all"` and `match-vip enable` to include current and future VIPs on the selected interfaces. They block the configured IP blocklist, the Botnet, Hosting, Malicious, Phishing, Proxy, Spam, Tor and VPN ISDB entries, and available ISDB scanner entries. Place future publishing rules below the denies. If an all-destination deny would overtake a scanner exception on the same interface pair, the audit flags the conflict and lists the specific VIPs in that deny.

The audit uses the existing GUI session and only reads firewall configuration. Denies in the same category share a multi-interface policy wherever they can use a common position. The CLI can move a narrowly scoped scanner exception above the grouped denies when it crosses no rule that could match the same traffic. The findings explain when grouping requires a split. An existing `all`-destination deny with VIP matching covers every published VIP on its interface path when it precedes the publishing allows. If an existing deny can close a gap from its current position, the CLI edits it by ID to re-enable the policy or enable `match-vip` as needed. If a wildcard ISDB deny is scoped to verified WAN source interfaces, the CLI appends missing ISDB entries to the existing policy. Denies with broader source interfaces are listed for review. It also flags unresolved VIP paths and missing source objects. The CLI applies to standard IPv4 policies with policy-based VIPs. Run the check again if the policy IDs or order change before you paste.

### 🛡️ Check Outbound Policies

1. Open **Policy & Objects → Firewall Policy**, then **FortiPlug → Check Outbound Policies**. The audit checks standard IPv4 policies in the current VDOM. It identifies Internet egress from WAN roles, SD-WAN uplinks and IPv4 default routes. It identifies internal interfaces from LAN and DMZ roles and existing outbound policy sources, excluding `ssl.root`.
2. Review the four outbound deny categories. **SMB** and **Directory** use destination `all`. Directory covers `LDAP_UDP`, `LDAPS`, `LDAP`, `KERBEROS` and `Kerberos Password`. **Threats** uses the configured Botnet, Phishing, Proxy, Spam, Tor and Malicious ISDB destinations and `Hosting-Bulletproof.Hosting`. **Blocklist** uses the configured IP blocklist as the destination. All four use source `all` on their selected interfaces.
3. Copy or download the proposed CLI. Compatible gaps share multi-interface policies. New and matching existing denies form the first block of rules on their outbound interface pairs. A matching disabled deny can be re-enabled and moved into that block. The findings list missing service, ISDB and address objects. The audit itself is read-only.

### Connected device lookup

Open **FortiPlug → Connected device lookup** on a FortiGate page. The table combines the current VDOM's ARP cache, device inventory, interface link state, and managed FortiSwitch observations. Filter by port, interface, hostname, IP address, MAC address, or vendor. When FortiGate reports a switch port for a MAC address, the table shows the switch and port.

Select **Download CSV** to export the displayed rows with their column headers. Clear the filter to export the full table.

The lookup reads observations already available to FortiGate. ARP cache entries can persist after a device disconnects. A device behind an unmanaged switch may appear with only its FortiGate interface. The dialog flags unavailable data sources and displays the data it could read.

FortiPlug uses vendor information from FortiGate when available. It matches remaining MAC prefixes locally against the public IEEE registry used by [WHOIS](https://github.com/arumes31/whois). The registry download sends no device addresses.

### 🛡️ DoS Policy Check

Open **FortiPlug → DoS Policy Check** from the Firewall Policy or DoS Policy page. For SD-WAN, the DoS check uses the direct WAN member interfaces on FortiOS 7.4 and 7.6.0. From 7.6.1, it uses `virtual-wan-link` when the default SD-WAN zone is active, or detected Internet-facing custom SD-WAN zones when applicable. Ordinary firewall zones still use their zone names. If the firmware version is unavailable, SD-WAN targets are flagged for review.

FortiPlug checks the scanner whitelist, then the Microsoft Teams whitelist, then the default policy. It proposes missing policies and targeted edits to existing policies, including explicit `move` commands where order needs to change. The scanner policy disables all anomalies. Teams and default policies use the configured thresholds and quarantine periods of two minutes and one day respectively. Missing whitelist address objects appear in the findings. Copy or download the CLI for use in the audited VDOM.

### ✏️ Bulk rename policies

1. Select policies in the GUI, then open **FortiPlug → Bulk rename policies** or the corresponding right-click action. You can also tick policies in the dialog. Enable **Unnamed policies only** to show policies whose current saved name is empty or whitespace. The filter preserves selections and edits, but **Rename**, **Select all** and **Regenerate names** only affect visible rows. Hidden selections are counted and excluded from saving. Successfully renamed policies leave the unnamed view; clear the filter to review them again.
2. Review the **SourceInterface-DestinationInterface_Description** preview. For example, with `_default=LAN`, a policy to `VLAN114` named `LANtoPortalManager` becomes `LAN-VLAN114_PortalManager`. The ID column and expandable policy details help identify each row.
3. Bulk Rename always labels the `ssl.root` interface `sslvpn`, as in `sslvpn-VL1_Helpdesk` or `VL1-sslvpn_Monitoring`. This fixed label takes priority over custom aliases. Other defaults include `x8=WAN`, `virtual-wan-link=sdwan` and `VPN_ADMIN*=VPN_ADM`. Multiple interfaces use a shared alias if they have one, otherwise the configured placeholder (initially `VLXX`).
4. Enter an individual or common purpose to override the suggestion. FortiPlug otherwise reuses meaningful text from the current name, including a description in parentheses after a route. For unnamed rules it compares destinations and configured services on the same interface pair and action. Specific source objects can supply the purpose for a broad destination. Address aliases, prefix removal and FQDN shortening are configurable. Expand **Policy details** to inspect all objects, services, ISDB entries and VIP mappings.
5. The shared name limit defaults to 35 characters and supports 20–40. The default style preserves the interface pair and flags missing descriptions, conflicts and overlength names for editing. Clearing **Use Interface-Interface_Description** restores the detailed formatter with service or VIP suffixes, automatic shortening and policy IDs for collisions. Full-name manual edits remain available in either style.
6. Review the selected rows, click **Rename N policies**, and confirm. FortiPlug writes only the name. **Regenerate names** clears individual edits for the visible rows.

The description style uses `VL90-VL100_ALL` for an unnamed, always-on accept policy from `VL090` to `VL100` with source `all`, destination `all` and service `ALL`. Numeric VL labels drop leading zeros unless you supply an interface alias. The CSV retains the configured interface names.

User, group and FSSO restrictions qualify the suggested purpose. For example, an LDAP group with common name `Access-Support_1stLVL` on a TCP9422/TCP9443 policy can produce `VL101-MGMT_ADM-MGMT-Support-L1`. Active posture tags supply a qualifier for tag-only rules and can distinguish policies with the same group. Expand **Policy details** or export the CSV to see the full groups, primary and secondary EMS tags, geographic tags, match logic and negation.

#### Review descriptions by CSV

1. **Export visible policies** downloads every row in the active filter, including unchecked rows and the current preview. Full source and destination lists, VIP mappings, ISDB entries and services provide context for a reviewer. Select **Include policy comments in CSV** if needed.
2. Edit the CSV in a spreadsheet or attach it with **Copy LLM prompt** in a chat that supports file creation. Download the returned `fortiplug-rename-reviewed.csv`. The editable columns are `decision` (`rename`, `keep` or `review`), `proposed_description` and optionally `reason`. Keep the identity fields and current name intact. Rows may be reordered or omitted.
3. **Import proposals** matches visible rows by firewall, VDOM, policy table, ID and UUID when available. It checks the current saved names and interfaces. An invalid or stale row rejects the import before any proposals are staged. Only visible rows marked `rename` are selected. FortiPlug rebuilds their names from its interface aliases and the imported description. Review errors in the preview and confirm the batch when ready.
4. **Export rename report** downloads the save attempts made during this dialog, including retries, errors and timestamps. Successful rows remain in the report after they leave the unnamed filter. Export before closing the dialog.

## ⚙️ Configuration

| Setting | Where | Default |
|---|---|---|
| Pasted policies start disabled | `PASTE_DISABLED` in [`src/features/policy-clipboard.js`](src/features/policy-clipboard.js) | `true` |
| Policy name limit (rename and paste) | **Shared name limit** in the bulk rename dialog | `35` |
| Copy shortcut | `shortcut` in [`src/features/copy-policies.js`](src/features/copy-policies.js) | `Alt+Shift+C` |
| Bulk edit shortcut | `shortcut` in [`src/features/bulk-interfaces.js`](src/features/bulk-interfaces.js) | `Alt+Shift+I` |

After changing a file, reload the extension in `about:debugging` (or rebuild / re-sign the `.xpi`).

**Multi-VDOM:** the VDOM is taken from the GUI URL (`?vdom=…`); all API calls are scoped to it.

---

## 🩺 Troubleshooting

| Symptom | Fix |
|---|---|
| No **FP** button | Reload the FortiGate tab after installing / reloading the extension. Check FortiPlug is enabled in `about:addons`. |
| *No "ID" column found* | Enable the **ID** column (see [Policy ID column](#policy-id-column)). |
| No FortiPlug entries in the right-click menu | ID column visible? Then run **FortiPlug → Diagnose** right after the right-click and check the `Last right-click:` line. |
| **Connected device lookup** | View link-up ports, detected devices, ARP entries, and MAC vendors. | FortiPlug button · toolbar popup |
| *No GUI selection detected* in bulk edit | Tick the policies in the dialog. To improve detection, run **Diagnose** with rows selected and open an issue with the `Selected in GUI` / `Row elements` lines. |
| *entry not found in datasource* | An interface isn't usable in policies on this FortiGate (member of SD-WAN, zone, switch, …). |
| *Config backup not available* | Your admin profile lacks backup permission; the output was generated from the REST API instead. |

**Diagnose** (FortiPlug button) prints everything FortiPlug detects — please include its output when opening an issue (redact names if needed).

---

## 🛠 Development

No build step, no dependencies — plain JavaScript loaded as content scripts.

```
fortiplug/
├── manifest.json               # extension manifest (MV2)
├── icons/fortiplug.svg
├── popup/                      # toolbar popup: actions + feature list
│   ├── popup.html
│   └── popup.js
└── src/
    ├── core.js                 # feature registry, REST API (session + CSRF), UI (launcher, toast, modal)
    ├── policy-names.js         # shared name limit, purpose extraction and structured shortening
    ├── main.js                 # FortiGate detection, activation, popup messaging
    └── features/
        ├── copy-policies.js    # list detection (shared) + copy filtered policies + diagnose
        ├── policy-clipboard.js # right-click copy / paste
        ├── bulk-interfaces.js  # bulk interface editor
        └── bulk-rename.js      # bulk rename with editable preview
```

### Adding a feature

1. Create `src/features/<name>.js`:
   ```js
   (() => {
     const FP = window.FortiPlug;
     FP.register({
       id: 'my-feature',
       label: 'My feature',
       description: 'What it does (shown in the popup).',
       usage: 'Where / how to use it',
       isAvailable: () => location.pathname.includes('/firewall/'),
       run: async () => FP.toast('Hello from FortiPlug', 'ok'),
     });
   })();
   ```
2. Add it to `content_scripts.js` in `manifest.json` (before `src/main.js`).
3. Add a `<script>` tag for it in `popup/popup.html`.

Useful helpers: `FP.request` / `FP.requestJson` (REST calls with session + CSRF), `FP.getVdom()`, `FP.policyList.collectList()` (IDs + selection of the current list), `FP.showModal`, `FP.toast`, `FP.copyText`.

Run the naming and dialog regression tests with Node.js (no dependencies):

```sh
node --test tests/*.test.cjs
```

Optionally set `FORTIPLUG_POLICY_SAMPLE` to the path of a local CLI policy excerpt to run the additional 43-policy reference check. This reads the file locally; the policy export is not included in the repository.

---

<div align="center">
<sub>Not affiliated with or endorsed by Fortinet. FortiGate and FortiOS are trademarks of Fortinet, Inc.<br>
Use at your own risk — review changes before enabling pasted or edited policies.</sub>
</div>
