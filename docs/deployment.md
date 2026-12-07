# Deploying to Microsoft Sentinel

[`deploy/artex-sentinel-content.json`](../deploy/artex-sentinel-content.json) is an ARM template that adds 32 hunting queries and 4 scheduled analytics rules to a Sentinel workspace.

**Status: generated and checked, not deployed.** The template is built by [`tools/build-arm-template.js`](../tools/build-arm-template.js). Every query in it has passed the validator, and the rule settings are checked against Sentinel's limits. It has not been deployed to Azure from here. Run the validate and what-if commands below against your own resource group first.

## What it creates

| Resource type | Count | Notes |
|---|---|---|
| `Microsoft.OperationalInsights/workspaces/savedSearches` | 32 | Category `Hunting Queries`. They appear under **Sentinel > Hunting > Queries** |
| `Microsoft.SecurityInsights/alertRules` (Scheduled) | 4 | `D1` to `D4`. Created disabled unless `enableRules` is true |

The 32 hunting queries are the 22 Sentinel hunts plus 10 of the Defender XDR hunts, converted for Sentinel: `Timestamp` is replaced with `TimeGenerated`, and the converted text is re-validated against the Sentinel schema before it is written. `4A-xdr` and `1E-xdr` are left out: `EntraIdSpnSignInEvents` exists only in Defender XDR, and `OAuthAppInfo` is meant to be read there.

Resource names are fixed identifiers derived from each hunt ID. Deploying again updates the same resources and does not create duplicates.

## Parameters

| Name | Type | Default | Meaning |
|---|---|---|---|
| `workspace` | string | none | Name of the Log Analytics workspace that Sentinel is enabled on |
| `enableRules` | bool | `false` | Create the analytics rules enabled |

## Deploy

You need a role that can write Sentinel analytics rules and workspace saved searches on the resource group, such as Microsoft Sentinel Contributor.

**1. Validate**

```bash
az deployment group validate \
  --resource-group <resource-group> \
  --template-file deploy/artex-sentinel-content.json \
  --parameters workspace=<workspace-name>
```

**2. Preview the changes**

```bash
az deployment group what-if \
  --resource-group <resource-group> \
  --template-file deploy/artex-sentinel-content.json \
  --parameters workspace=<workspace-name>
```

**3. Deploy**

```bash
az deployment group create \
  --resource-group <resource-group> \
  --template-file deploy/artex-sentinel-content.json \
  --parameters workspace=<workspace-name>
```

In Azure Government, run `az cloud set --name AzureUSGovernment` before you sign in.

You can also use the portal: **Deploy a custom template > Build your own template in the editor**, then paste the file.

## After deployment

1. Open **Sentinel > Hunting > Queries** and filter on "ARTEX".
2. Run `ARTEX 0 - Log coverage check`.
3. Edit `ARTEX 1B` and `ARTEX 3C` to replace the placeholder IP addresses before you run them.
4. For the October campaign, run `ARTEX 1C`, `ARTEX 1D` and the converted `ARTEX 1F`. Defender XDR itself no longer holds October data.
5. Leave the analytics rules disabled until you have followed [Promoting hunts to detections](promoting-to-detections.md).

## Rebuilding the template

Edit the `.kql` files or the manifests, then:

```bash
npm ci
npm test            # validates queries and fails if the template is out of date
npm run build:arm   # regenerates deploy/artex-sentinel-content.json
```

## Removing it

Delete the hunting queries from **Hunting > Queries** and the rules from **Analytics**. ARM does not remove resources when a template is redeployed without them.
