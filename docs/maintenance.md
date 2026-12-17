# FortiPlug troubleshooting and development

[Back to FortiPlug](../README.md)

## Troubleshooting

| Symptom | Fix |
|---|---|
| FortiPlug logo button missing | Reload the FortiGate tab after installing / reloading the extension. Check FortiPlug is enabled in `about:addons`. |
| *No "ID" column found* | Enable the **ID** column (see [Policy ID column](../README.md#policy-id-column)). |
| No FortiPlug entries in the right-click menu | ID column visible? Then run **FortiPlug → Diagnose** right after the right-click and check the `Last right-click:` line. |
| *No GUI selection detected* in bulk edit | Tick the policies in the dialog. To improve detection, run **Diagnose** with rows selected and open an issue with the `Selected in GUI` / `Row elements` lines. |
| *entry not found in datasource* | An interface isn't usable in policies on this FortiGate (member of SD-WAN, zone, switch, …). |
| *Config backup not available* | Your admin profile lacks backup permission; the output was generated from the REST API instead. |

Before sharing **Diagnose** output in an issue, remove firewall hostnames, addresses, object names and other deployment details.

---

## Development

The extension uses plain JavaScript with no build step. Firefox loads the content scripts in the order listed in [the manifest](../manifest.json). Shared GUI and REST helpers live in [core.js](../src/core.js), and each [feature](../src/features) registers the actions it exposes.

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
