# OpenID Connect Conformance Report

<!-- oidc-conformance: run_id=47251692136 run_attempt=1 -->

Automated results from the OpenID Foundation Conformance Suite.

- **Run:** [#47251692136 (attempt 1)](https://github.com/hyunrealshadow/identity/actions/runs/47251692136/attempts/1) · [Workflow history](https://github.com/hyunrealshadow/identity/actions/workflows/oidc-conformance.yml)
- **Commit:** [`e3d14103`](https://github.com/hyunrealshadow/identity/commit/e3d141030456148e36242d72cfb672375f41b04b) (`main`)
- **Jobs:** Setup **success** · Plans **failure**

## Overview

| Plans | Completed | Failed | Incomplete | Missing |
| ---: | ---: | ---: | ---: | ---: |
| **43** | **2** | **0** | **1** | **40** |

| Modules | Passed | Failed | Warnings | Skipped | Review |
| ---: | ---: | ---: | ---: | ---: | ---: |
| **43** | **30** | **1** | **0** | **0** | **12** |

## Plan Results

| Plan | Response Type | Status | Passed | Failed | Warnings | Skipped | Review | Report |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `dynamic-code` | `code` | Completed | 17 | 0 | 0 | 0 | 6 | [View](https://www.certification.openid.net/plan-detail.html?plan=lxJePfpf52fu8&public=true) |
| `dynamic-id-token` | `id_token` | Incomplete | 0 | 1 | 0 | 0 | 0 | [View](https://www.certification.openid.net/plan-detail.html?plan=2T3yiaWwtSwFs&public=true) |
| `dynamic-id-token-token` | `id_token token` | Completed | 13 | 0 | 0 | 0 | 6 | [View](https://www.certification.openid.net/plan-detail.html?plan=VhYvcdlTNg1JI&public=true) |
| `dynamic-code-id-token` | `code id_token` | Missing | — | — | — | — | — | — |
| `dynamic-code-token` | `code token` | Missing | — | — | — | — | — | — |
| `dynamic-code-id-token-token` | `code id_token token` | Missing | — | — | — | — | — | — |
| `basic` | — | Missing | — | — | — | — | — | — |
| `implicit` | — | Missing | — | — | — | — | — | — |
| `hybrid` | — | Missing | — | — | — | — | — | — |
| `config` | — | Missing | — | — | — | — | — | — |
| `formpost-basic` | — | Missing | — | — | — | — | — | — |
| `formpost-implicit` | — | Missing | — | — | — | — | — | — |
| `formpost-hybrid` | — | Missing | — | — | — | — | — | — |
| `third-party-init-code` | `code` | Missing | — | — | — | — | — | — |
| `third-party-init-id-token` | `id_token` | Missing | — | — | — | — | — | — |
| `third-party-init-id-token-token` | `id_token token` | Missing | — | — | — | — | — | — |
| `third-party-init-code-id-token` | `code id_token` | Missing | — | — | — | — | — | — |
| `third-party-init-code-token` | `code token` | Missing | — | — | — | — | — | — |
| `third-party-init-code-id-token-token` | `code id_token token` | Missing | — | — | — | — | — | — |
| `rp-init-logout-code` | `code` | Missing | — | — | — | — | — | — |
| `rp-init-logout-id-token` | `id_token` | Missing | — | — | — | — | — | — |
| `rp-init-logout-id-token-token` | `id_token token` | Missing | — | — | — | — | — | — |
| `rp-init-logout-code-id-token` | `code id_token` | Missing | — | — | — | — | — | — |
| `rp-init-logout-code-token` | `code token` | Missing | — | — | — | — | — | — |
| `rp-init-logout-code-id-token-token` | `code id_token token` | Missing | — | — | — | — | — | — |
| `session-code` | `code` | Missing | — | — | — | — | — | — |
| `session-id-token` | `id_token` | Missing | — | — | — | — | — | — |
| `session-id-token-token` | `id_token token` | Missing | — | — | — | — | — | — |
| `session-code-id-token` | `code id_token` | Missing | — | — | — | — | — | — |
| `session-code-token` | `code token` | Missing | — | — | — | — | — | — |
| `session-code-id-token-token` | `code id_token token` | Missing | — | — | — | — | — | — |
| `backchannel-code` | `code` | Missing | — | — | — | — | — | — |
| `backchannel-id-token` | `id_token` | Missing | — | — | — | — | — | — |
| `backchannel-id-token-token` | `id_token token` | Missing | — | — | — | — | — | — |
| `backchannel-code-id-token` | `code id_token` | Missing | — | — | — | — | — | — |
| `backchannel-code-token` | `code token` | Missing | — | — | — | — | — | — |
| `backchannel-code-id-token-token` | `code id_token token` | Missing | — | — | — | — | — | — |
| `frontchannel-code` | `code` | Missing | — | — | — | — | — | — |
| `frontchannel-id-token` | `id_token` | Missing | — | — | — | — | — | — |
| `frontchannel-id-token-token` | `id_token token` | Missing | — | — | — | — | — | — |
| `frontchannel-code-id-token` | `code id_token` | Missing | — | — | — | — | — | — |
| `frontchannel-code-token` | `code token` | Missing | — | — | — | — | — | — |
| `frontchannel-code-id-token-token` | `code id_token token` | Missing | — | — | — | — | — | — |

## Notes

- **Status:** `Completed` means every module in the plan finished with zero failures (warnings, skips, and review items still warrant inspection); `Incomplete` marks interrupted or invalid reports; `Missing` means no report was produced.
- **Review:** Counts modules awaiting manual screenshot or UI verification (`REVIEW` or `MANUAL_REVIEW_REQUIRED`) in the conformance suite.
- **Scope:** Results reflect the commit and CI deployment above and do not constitute formal OpenID certification.
