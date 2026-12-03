# FortiPlug

[![Tests](https://github.com/arumes31/fortiplug/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/arumes31/fortiplug/actions/workflows/test.yml) [![Firefox extension checks](https://github.com/arumes31/fortiplug/actions/workflows/firefox-extension.yml/badge.svg?branch=main)](https://github.com/arumes31/fortiplug/actions/workflows/firefox-extension.yml)

FortiPlug adds policy tools to the FortiGate web GUI in Firefox. Copy the policies in a filtered view as FortiOS CLI, find missing WAN protections, or preview a batch of interface and name changes. It uses your signed-in FortiGate session.

![Bulk rename combines incoming LAN, outgoing WAN and purpose DNS into LAN-WAN_DNS.](docs/policy-name.svg)

[Quick start](#quick-start) · [Policy tools](#policy-tools) · [Security checks and permissions](#security-checks-and-permissions) · [Troubleshooting](#troubleshooting)

## Quick start

1. Download or clone this repository. Open `about:debugging#/runtime/this-firefox` in Firefox 115 or later.
2. Choose **Load Temporary Add-on…** and select the repository’s `manifest.json`. Reload your signed-in FortiGate tab.
3. Open **Policy & Objects → Firewall Policy** and filter to a policy you recognize. Choose **FortiPlug → Copy config of filtered policies** (`Alt+Shift+C`).
4. The dialog shows a `config firewall policy` block for the filtered rows in GUI order. You can copy or download it. This action reads the policy configuration.

Firefox removes temporary add-ons on restart. After updating a temporary installation, click **Reload** in `about:debugging` and reload the FortiGate tab. For routine use, [install a signed copy](#install-a-signed-copy).

## Policy tools

| Task | Open in FortiPlug | Result |
| --- | --- | --- |
| Review or export policies | [Copy filtered policies](#copy-filtered-policies) | Clipboard or downloadable CLI in display order |
| Duplicate a rule | [Copy / paste any policy](#copy--paste-any-policy) | Copy placed above or below a target, initially disabled |
| Update several rules | [Bulk edit interfaces](#bulk-edit-interfaces) or [Bulk rename policies](#bulk-rename-policies) | Editable preview and per-policy results |
| Review naming offline | [Review descriptions by CSV](#review-descriptions-by-csv) | Export visible rows, import proposals, download a rename report |
| Audit Internet-facing rules | [Inbound VIP](#check-inbound-vip-policies), [outbound](#check-outbound-policies) or [DoS](#dos-policy-check) check | Findings and ordered CLI to review and apply in the audited VDOM |
| Identify a connected device | [Connected device lookup](#connected-device-lookup) | Search ports, devices, MAC addresses and vendors, then export the displayed rows |
| Identify a GUI row | [Policy ID column](#policy-id-column) or **Diagnose** | See the policy ID or inspect what FortiPlug detected |

## Security checks and permissions

| GitHub check | What it verifies |
| --- | --- |
| [Mozilla add-on lint](.github/workflows/firefox-extension.yml) | Runs Mozilla’s `web-ext lint` on the manifest, popup, icons and runtime scripts for pull requests and pushes to `main`. Validation errors fail the job. |
| [Permission regression test](tests/manifest-permissions.test.cjs) | Flags changes to the declared API and host permission lists so reviewers can assess new access. Runs in the [test workflow](.github/workflows/test.yml). |
| [User-interaction tests](tests/event-provenance.test.cjs) | Exercise how the extension handles synthetic page events and trusted user interaction. |

**What Firefox grants.** FortiPlug declares `<all_urls>` because administrators choose the FortiGate hostname, IP address and port. It detects the FortiGate GUI before enabling its tools. `clipboardWrite` supports copying CLI, and `storage` supports features such as copying a policy across page reloads. Firewall requests use the active GUI session and its permissions.

**What leaves the browser.** Device lookup can download the public IEEE vendor registry and match MAC prefixes locally. CSV review is an explicit export. Inspect the exported policy fields before sharing a file with an external reviewer or LLM.

## Installation options

### Install a signed copy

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

### Test an unsigned package

1. Open **`about:config`**, set **`xpinstall.signatures.required`** to **`false`**.
2. Package the folder as an `.xpi` (a zip with `manifest.json` at the root):
   ```sh
   npx web-ext build          # → web-ext-artifacts/fortiplug-<version>.zip
   ```
   or zip the contents manually and rename the file to `fortiplug.xpi`.
3. **`about:addons`** → ⚙️ → **Install Add-on From File…** → select the file.

### Pin the toolbar button

Firefox hides new extension icons in the **Extensions menu** (🧩 puzzle piece, right of the address bar):

1. Click 🧩 → find **FortiPlug** → click its ⚙️ gear → **Pin to Toolbar**.
2. Clicking the icon opens the popup with **On this page** (runnable actions) and **Features** (full list with usage).

## Using FortiPlug

### Policy ID column

When **Policy & Objects → Firewall Policy** opens, FortiPlug shows **ID** immediately after **Policy** on supported tables. If FortiGate ignores the automatic drag, FortiPlug can apply the order locally to the headers and rows. Use **FortiPlug → Set up policy ID column** to retry.

The **FortiPlug** logo button appears at the bottom right of every FortiGate page.

### Copy filtered policies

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

### Copy / paste any policy

1. **Right-click** a policy → **FortiPlug: Copy policy 49**.
2. **Right-click** the target policy → **FortiPlug: Paste 49 above X** or **… below X**.
3. FortiPlug creates the copy with a new ID, the name suffixed `_copy`, **disabled**, moves it into place and reloads the page.
4. Review the copy and enable it.

The copied policy survives page reloads, so you can also paste on **another FortiGate** — as long as the referenced interfaces and objects exist there. Pasting a policy that was copied on a different host asks for confirmation first.

### Bulk edit interfaces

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

### Check inbound VIP policies

Both audits look for `eworx-IP-Blocklist` in the current VDOM’s address objects, groups and address feeds. That exact name takes priority. If it is absent, a single configured `IP-Blocklist` or `*-IP-Blocklist` can supply the name. The findings flag missing or ambiguous alternatives for review.

1. Open **Policy & Objects → Firewall Policy**, then **FortiPlug → Check inbound VIP policies**. The audit reads the current VDOM’s complete IPv4 policy table regardless of GUI filters.
2. Review the findings for each inbound path. FortiPlug identifies WAN ingress from interface roles, SD-WAN membership, and IPv4 default routes. It uses existing enabled VIP or VIP-group policies to identify the destination interface for each VIP or virtual server. Both inbound VIP and outbound checks skip `LB-EXADM`, `SYSLOG-IF`, `LB-SSLVPN-DNS`, `LB-DNS`, WiFi SSIDs in Bridge or Mesh mode, and any policy zones containing those interfaces.
3. Copy or download the proposed FortiOS CLI and paste it in the audited VDOM. The scanner exception targets explicit VIPs. New denies use `dstaddr "all"` and `match-vip enable` to include current and future VIPs on the selected interfaces. They block the configured IP blocklist, the Botnet, Hosting, Malicious, Phishing, Proxy, Spam, Tor and VPN ISDB entries, and available ISDB scanner entries. Place future publishing rules below the denies. If an all-destination deny would overtake a scanner exception on the same interface pair, the audit flags the conflict and lists the specific VIPs in that deny.

The audit uses the existing GUI session and only reads firewall configuration. Denies in the same category share a multi-interface policy wherever they can use a common position. The CLI can move a narrowly scoped scanner exception above the grouped denies when it crosses no rule that could match the same traffic. The findings explain when grouping requires a split. An existing `all`-destination deny with VIP matching covers every published VIP on its interface path when it precedes the publishing allows. If an existing deny can close a gap from its current position, the CLI edits it by ID to re-enable the policy or enable `match-vip` as needed. If a wildcard ISDB deny is scoped to verified WAN source interfaces, the CLI appends missing ISDB entries to the existing policy. Denies with broader source interfaces are listed for review. It also flags unresolved VIP paths and missing source objects. The CLI applies to standard IPv4 policies with policy-based VIPs. Run the check again if the policy IDs or order change before you paste.

### Check Outbound Policies

1. Open **Policy & Objects → Firewall Policy**, then **FortiPlug → Check Outbound Policies**. The audit checks standard IPv4 policies in the current VDOM. It identifies Internet egress from WAN roles, SD-WAN uplinks and IPv4 default routes. It identifies internal interfaces from LAN and DMZ roles and existing outbound policy sources, excluding `ssl.root`.
2. Review the four outbound deny categories. **SMB** and **Directory** use destination `all`. Directory covers `LDAP_UDP`, `LDAPS`, `LDAP`, `KERBEROS` and `Kerberos Password`. **Threats** uses the configured Botnet, Phishing, Proxy, Spam, Tor and Malicious ISDB destinations and `Hosting-Bulletproof.Hosting`. **Blocklist** uses the configured IP blocklist as the destination. All four use source `all` on their selected interfaces.
3. Copy or download the proposed CLI. Compatible gaps share multi-interface policies. New and matching existing denies form the first block of rules on their outbound interface pairs. A matching disabled deny can be re-enabled and moved into that block. The findings list missing service, ISDB and address objects. The audit itself is read-only.

### Connected device lookup

Open **FortiPlug → Connected device lookup** on a FortiGate page. The table combines the current VDOM's ARP cache, device inventory, interface link state, and managed FortiSwitch observations. Filter by port, interface, hostname, IP address, MAC address, or vendor. When FortiGate reports a switch port for a MAC address, the table shows the switch and port.

Select **Download CSV** to export the displayed rows with their column headers. Clear the filter to export the full table.

The lookup reads observations already available to FortiGate. ARP cache entries can persist after a device disconnects. A device behind an unmanaged switch may appear with only its FortiGate interface. The dialog flags unavailable data sources and displays the data it could read.

FortiPlug uses vendor information from FortiGate when available. It matches remaining MAC prefixes locally against the public IEEE registry used by [WHOIS](https://github.com/arumes31/whois). The registry download sends no device addresses.

### DoS Policy Check

Open **FortiPlug → DoS Policy Check** from the Firewall Policy or DoS Policy page. For SD-WAN, the DoS check uses the direct WAN member interfaces on FortiOS 7.4 and 7.6.0. From 7.6.1, it uses `virtual-wan-link` when the default SD-WAN zone is active, or detected Internet-facing custom SD-WAN zones when applicable. Ordinary firewall zones still use their zone names. If the firmware version is unavailable, SD-WAN targets are flagged for review.

FortiPlug checks the scanner whitelist, then the Microsoft Teams whitelist, then the default policy. It proposes missing policies and targeted edits to existing policies, including explicit `move` commands where order needs to change. The scanner policy disables all anomalies. Teams and default policies use the configured thresholds and quarantine periods of two minutes and one day respectively. Missing whitelist address objects appear in the findings. Copy or download the CLI for use in the audited VDOM.

### Bulk rename policies

1. Select policies in the GUI, then open **FortiPlug → Bulk rename policies** or the corresponding right-click action. You can also tick policies in the dialog. Enable **Unnamed policies only** to show policies whose current saved name is empty or whitespace. The filter preserves selections and edits, but **Rename**, **Select all** and **Regenerate names** only affect visible rows. Hidden selections are counted and excluded from saving. Successfully renamed policies leave the unnamed view; clear the filter to review them again.
2. Review the **SourceInterface-DestinationInterface_Description** preview. For example, with `_default=LAN`, a policy to `VLAN114` named `LANtoPortalManager` becomes `LAN-VLAN114_PortalManager`. The ID column and expandable policy details help identify each row.
3. Bulk Rename always labels the `ssl.root` interface `sslvpn`, as in `sslvpn-VL1_Helpdesk` or `VL1-sslvpn_Monitoring`. This fixed label takes priority over custom aliases. Other defaults include `x8=WAN`, `virtual-wan-link=sdwan` and `VPN_ADMIN*=VPN_ADM`. Multiple interfaces use a shared alias if they have one, otherwise the configured placeholder (initially `VLXX`).
4. Enter an individual or common purpose to override the suggestion. FortiPlug otherwise reuses meaningful text from the current name, including a description in parentheses after a route. For unnamed rules it compares destinations and configured services on the same interface pair and action. Specific source objects can supply the purpose for a broad destination. Address aliases, prefix removal and FQDN shortening are configurable. Expand **Policy details** to inspect all objects, services, ISDB entries and VIP mappings.
5. The shared name limit defaults to 35 characters and supports 20–40. The default style preserves the interface pair and flags missing descriptions, conflicts and overlength names for editing. Clearing **Use Interface-Interface_Description** restores the detailed formatter with service or VIP suffixes, automatic shortening and policy IDs for collisions. Full-name manual edits remain available in either style.
6. Review the selected rows, click **Rename N policies**, and confirm. FortiPlug writes only the name. **Regenerate names** clears individual edits for the visible rows.

The description style uses `VL90-VL100_ALL` for an unnamed, always-on accept policy from `VL090` to `VL100` with source `all`, destination `all` and service `ALL`. Numeric VL labels drop leading zeros unless you supply an interface alias. The CSV retains the configured interface names.

User, group and FSSO restrictions qualify the suggested purpose. For example, corresponding support-group and management-port values can produce a description such as `ADM-MGMT-Support-L1`. Active posture tags supply a qualifier for tag-only rules and can distinguish policies with the same group. Expand **Policy details** or export the CSV to see the full groups, primary and secondary EMS tags, geographic tags, match logic and negation.

#### Review descriptions by CSV

1. **Export visible policies** downloads every row in the active filter, including unchecked rows and the current preview. Full source and destination lists, VIP mappings, ISDB entries and services provide context for a reviewer. Select **Include policy comments in CSV** if needed.
2. Edit the CSV in a spreadsheet or attach it with **Copy LLM prompt** in a chat that supports file creation. Download the returned `fortiplug-rename-reviewed.csv`. The editable columns are `decision` (`rename`, `keep` or `review`), `proposed_description` and optionally `reason`. Keep the identity fields and current name intact. Rows may be reordered or omitted.
3. **Import proposals** matches visible rows by firewall, VDOM, policy table, ID and UUID when available. It checks the current saved names and interfaces. An invalid or stale row rejects the import before any proposals are staged. Only visible rows marked `rename` are selected. FortiPlug rebuilds their names from its interface aliases and the imported description. Review errors in the preview and confirm the batch when ready.
4. **Export rename report** downloads the save attempts made during this dialog, including retries, errors and timestamps. Successful rows remain in the report after they leave the unnamed filter. Export before closing the dialog.

## Configuration

| Setting | Where | Default |
|---|---|---|
| Pasted policies start disabled | `PASTE_DISABLED` in [`src/features/policy-clipboard.js`](src/features/policy-clipboard.js) | `true` |
| Policy name limit (rename and paste) | **Shared name limit** in the bulk rename dialog | `35` |
| Copy shortcut | `shortcut` in [`src/features/copy-policies.js`](src/features/copy-policies.js) | `Alt+Shift+C` |
| Bulk edit shortcut | `shortcut` in [`src/features/bulk-interfaces.js`](src/features/bulk-interfaces.js) | `Alt+Shift+I` |

After changing a file, reload the extension in `about:debugging` (or rebuild / re-sign the `.xpi`).

**Multi-VDOM:** the VDOM is taken from the GUI URL (`?vdom=…`); all API calls are scoped to it.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| FortiPlug logo button missing | Reload the FortiGate tab after installing / reloading the extension. Check FortiPlug is enabled in `about:addons`. |
| *No "ID" column found* | Enable the **ID** column (see [Policy ID column](#policy-id-column)). |
| No FortiPlug entries in the right-click menu | ID column visible? Then run **FortiPlug → Diagnose** right after the right-click and check the `Last right-click:` line. |
| *No GUI selection detected* in bulk edit | Tick the policies in the dialog. To improve detection, run **Diagnose** with rows selected and open an issue with the `Selected in GUI` / `Row elements` lines. |
| *entry not found in datasource* | An interface isn't usable in policies on this FortiGate (member of SD-WAN, zone, switch, …). |
| *Config backup not available* | Your admin profile lacks backup permission; the output was generated from the REST API instead. |

Before sharing **Diagnose** output in an issue, remove firewall hostnames, addresses, object names and other deployment details.

---

## Development

The extension uses plain JavaScript with no build step. Firefox loads the content scripts in the order listed in [the manifest](manifest.json). Shared GUI and REST helpers live in [core.js](src/core.js), and each [feature](src/features) registers the actions it exposes.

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
2. Add its path to `content_scripts[0].js` in `manifest.json` (before `src/main.js`).
3. Add a `<script>` tag for it in `popup/popup.html`.

Useful helpers: `FP.request` / `FP.requestJson` (REST calls with session + CSRF), `FP.getVdom()`, `FP.policyList.collectList()` (IDs + selection of the current list), `FP.showModal`, `FP.toast`, `FP.copyText`.

Run the regression tests with Node.js (no dependencies):

```sh
node --test tests/*.test.cjs
```

Optionally set `FORTIPLUG_POLICY_SAMPLE` to the path of a local CLI policy excerpt to run the additional 43-policy reference check. This reads the file locally; the policy export is not included in the repository.


FortiPlug is independent of Fortinet. FortiGate and FortiOS are trademarks of Fortinet, Inc.
