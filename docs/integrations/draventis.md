# Draventis

<!-- sources: action.yml, src/chargate/defectdojo.py -->

[Draventis](https://github.com/MagmaMoose/draventis) runs dynamic scans (DAST: OWASP ZAP and
Nuclei sending real HTTP requests) against sites that are already deployed, on a schedule,
and reimports the findings into DefectDojo. Chargate does the opposite half: static
analysis of the code in a pull request, before anything is deployed. Neither calls the
other. They meet in DefectDojo.

Counterpart page: [Chargate, from Draventis's side](https://docs.magmamoose.com/draventis/integrations/chargate/).

## What crosses the boundary

Nothing crosses directly. Both write to the same DefectDojo:

| | Chargate | Draventis |
| --- | --- | --- |
| What | The full SARIF of a static scan | ZAP and Nuclei results |
| When | Every gate run (pull requests included) | On each target's schedule (`nightly` or `weekly`) |
| DefectDojo product | `defectdojo_product`, default the repository name | The target's `product`, default the target's `name` |
| DefectDojo engagement | `defectdojo_engagement`, default `ci` | `DAST - <target name>` (`engagement_prefix` plus the name) |
| Import | `reimport-scan`, closing old findings | `reimport-scan`, closing old findings |

To see a service's code findings and its runtime findings under one product, set the
Draventis target's `product` to the name Chargate uses, which is the repository name unless
you set `defectdojo_product`:

```yaml
# Draventis targets file
targets:
  - name: payments-staging
    url: https://payments.staging.example.com
    product: payments          # the repository name Chargate imports under
    policy: baseline
```

The engagements stay separate (`ci` and `DAST - payments-staging`), so neither import
closes the other's findings.

## Where each one stops

Chargate never sends a request to a running service, so it can't find a missing security
header, an exposed admin path or a misconfigured TLS endpoint. Draventis never reads source,
so it can't find a hard-coded secret or a vulnerable dependency that no request reaches.
Use both.

## When one side is missing or fails

- **No Draventis.** DefectDojo holds static findings only for that product. Nothing in
  Chargate changes.
- **No Chargate sink.** DefectDojo holds DAST findings only. The pull request gate still
  works.
- **Different product names.** Both still import, into two products. Nothing errors; the
  findings are just harder to see together.

From DefectDojo, [Ponvara](ponvara.md) can file the serious findings of either kind as
GitHub issues.
