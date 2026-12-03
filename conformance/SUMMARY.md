# OIDC conformance summary

<!-- oidc-conformance: run_id=47049124822 run_attempt=1 -->

This file is generated from the latest completed report publication. It records the run below, including failures and incomplete plans.

- CI run: [Run 47049124822, attempt 1](https://github.com/hyunrealshadow/identity/actions/runs/47049124822/attempts/1)
- Workflow: [Latest CI runs](https://github.com/hyunrealshadow/identity/actions/workflows/oidc-conformance.yml)
- Source commit: [d77cc8e386d9b49a15f10a113e8cb7142f563987](https://github.com/hyunrealshadow/identity/commit/d77cc8e386d9b49a15f10a113e8cb7142f563987)
- Branch: `main`
- Preparation: **success**
- Plan jobs: **failure**

Plans: **43** expected; **0** completed; **0** failed; **2** incomplete; **41** without a report.

Recorded module results: **4** passed, **2** failed, **0** warnings, **0** skipped, **0** requiring review.

## Plan results

| Plan | Response type | Status | Passed | Failed | Warnings | Skipped | UI review | Official results |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| dynamic-code | code | INCOMPLETE | 3 | 1 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=Klwqm2rScZ93a&public=true) |
| dynamic-id-token | id_token | INCOMPLETE | 1 | 1 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=iKeSoW7FOY484&public=true) |
| dynamic-id-token-token | id_token token | NO_REPORT | — | — | — | — | — | — |
| dynamic-code-id-token | code id_token | NO_REPORT | — | — | — | — | — | — |
| dynamic-code-token | code token | NO_REPORT | — | — | — | — | — | — |
| dynamic-code-id-token-token | code id_token token | NO_REPORT | — | — | — | — | — | — |
| basic | — | NO_REPORT | — | — | — | — | — | — |
| implicit | — | NO_REPORT | — | — | — | — | — | — |
| hybrid | — | NO_REPORT | — | — | — | — | — | — |
| config | — | NO_REPORT | — | — | — | — | — | — |
| formpost-basic | — | NO_REPORT | — | — | — | — | — | — |
| formpost-implicit | — | NO_REPORT | — | — | — | — | — | — |
| formpost-hybrid | — | NO_REPORT | — | — | — | — | — | — |
| third-party-init-code | code | NO_REPORT | — | — | — | — | — | — |
| third-party-init-id-token | id_token | NO_REPORT | — | — | — | — | — | — |
| third-party-init-id-token-token | id_token token | NO_REPORT | — | — | — | — | — | — |
| third-party-init-code-id-token | code id_token | NO_REPORT | — | — | — | — | — | — |
| third-party-init-code-token | code token | NO_REPORT | — | — | — | — | — | — |
| third-party-init-code-id-token-token | code id_token token | NO_REPORT | — | — | — | — | — | — |
| rp-init-logout-code | code | NO_REPORT | — | — | — | — | — | — |
| rp-init-logout-id-token | id_token | NO_REPORT | — | — | — | — | — | — |
| rp-init-logout-id-token-token | id_token token | NO_REPORT | — | — | — | — | — | — |
| rp-init-logout-code-id-token | code id_token | NO_REPORT | — | — | — | — | — | — |
| rp-init-logout-code-token | code token | NO_REPORT | — | — | — | — | — | — |
| rp-init-logout-code-id-token-token | code id_token token | NO_REPORT | — | — | — | — | — | — |
| session-code | code | NO_REPORT | — | — | — | — | — | — |
| session-id-token | id_token | NO_REPORT | — | — | — | — | — | — |
| session-id-token-token | id_token token | NO_REPORT | — | — | — | — | — | — |
| session-code-id-token | code id_token | NO_REPORT | — | — | — | — | — | — |
| session-code-token | code token | NO_REPORT | — | — | — | — | — | — |
| session-code-id-token-token | code id_token token | NO_REPORT | — | — | — | — | — | — |
| backchannel-code | code | NO_REPORT | — | — | — | — | — | — |
| backchannel-id-token | id_token | NO_REPORT | — | — | — | — | — | — |
| backchannel-id-token-token | id_token token | NO_REPORT | — | — | — | — | — | — |
| backchannel-code-id-token | code id_token | NO_REPORT | — | — | — | — | — | — |
| backchannel-code-token | code token | NO_REPORT | — | — | — | — | — | — |
| backchannel-code-id-token-token | code id_token token | NO_REPORT | — | — | — | — | — | — |
| frontchannel-code | code | NO_REPORT | — | — | — | — | — | — |
| frontchannel-id-token | id_token | NO_REPORT | — | — | — | — | — | — |
| frontchannel-id-token-token | id_token token | NO_REPORT | — | — | — | — | — | — |
| frontchannel-code-id-token | code id_token | NO_REPORT | — | — | — | — | — | — |
| frontchannel-code-token | code token | NO_REPORT | — | — | — | — | — | — |
| frontchannel-code-id-token-token | code id_token token | NO_REPORT | — | — | — | — | — | — |

`COMPLETED` means all expected modules finished; warnings, skips, and review outcomes still require inspection. `INCOMPLETE` includes interrupted, invalid, or internally inconsistent reports. Module counts are recomputed from individual results where available. Missing evidence is never treated as a pass.

For each plan, this report uses the latest available evidence from this run. Rerunning failed jobs can reuse successful plans from earlier attempts; a newer plan attempt replaces its earlier evidence even when its report is missing or invalid.

Results apply to the source commit, build features, client configuration, and deployment tested by this CI run. This report does not establish OpenID certification.
