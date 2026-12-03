# OIDC conformance summary

<!-- oidc-conformance: run_id=47053239798 run_attempt=1 -->

This file is generated from the latest completed report publication. It records the run below, including failures and incomplete plans.

- CI run: [Run 47053239798, attempt 1](https://github.com/hyunrealshadow/identity/actions/runs/47053239798/attempts/1)
- Workflow: [Latest CI runs](https://github.com/hyunrealshadow/identity/actions/workflows/oidc-conformance.yml)
- Source commit: [37a2cea9dc981c697476dc17e415f8271f51a64c](https://github.com/hyunrealshadow/identity/commit/37a2cea9dc981c697476dc17e415f8271f51a64c)
- Branch: `main`
- Preparation: **success**
- Plan jobs: **failure**

Plans: **43** expected; **34** completed; **0** failed; **9** incomplete; **0** without a report.

Recorded module results: **232** passed, **9** failed, **7** warnings, **40** skipped, **97** requiring review.

## Plan results

| Plan | Response type | Status | Passed | Failed | Warnings | Skipped | UI review | Official results |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| dynamic-code | code | COMPLETED | 15 | 0 | 1 | 1 | 6 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=s9rX7cYuFzVaK&public=true) |
| dynamic-id-token | id_token | COMPLETED | 11 | 0 | 1 | 0 | 6 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=siApgJof7rzBu&public=true) |
| dynamic-id-token-token | id_token token | COMPLETED | 12 | 0 | 1 | 0 | 6 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=2yYMS6HiwbLan&public=true) |
| dynamic-code-id-token | code id_token | COMPLETED | 14 | 0 | 1 | 1 | 6 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=SKuvJkYFahF1k&public=true) |
| dynamic-code-token | code token | COMPLETED | 15 | 0 | 1 | 1 | 6 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=xEcNghy1P6BCC&public=true) |
| dynamic-code-id-token-token | code id_token token | COMPLETED | 14 | 0 | 1 | 1 | 6 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=CtGnl1rFNIzTE&public=true) |
| basic | — | INCOMPLETE | 10 | 1 | 0 | 6 | 2 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=pcFv4xD4UT8ff&public=true) |
| implicit | — | COMPLETED | 34 | 0 | 0 | 12 | 8 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=A3Y2CA26cpQS6&public=true) |
| hybrid | — | INCOMPLETE | 37 | 1 | 0 | 12 | 6 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=9ZZBa09UUF4JT&public=true) |
| config | — | COMPLETED | 0 | 0 | 1 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=1UO68ecohykDG&public=true) |
| formpost-basic | — | INCOMPLETE | 6 | 1 | 0 | 6 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=mc760izpthJtL&public=true) |
| formpost-implicit | — | INCOMPLETE | 1 | 1 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=7nn7PngUicbca&public=true) |
| formpost-hybrid | — | INCOMPLETE | 0 | 1 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=Fl3Ohgq1AvZPV&public=true) |
| third-party-init-code | code | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=2HBwytoaR6ygg&public=true) |
| third-party-init-id-token | id_token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=kA24zxUSsgDER&public=true) |
| third-party-init-id-token-token | id_token token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=wNAExwdFe9Ec1&public=true) |
| third-party-init-code-id-token | code id_token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=VlRgBT2yd5nS9&public=true) |
| third-party-init-code-token | code token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=Z5tuCqrDILLVs&public=true) |
| third-party-init-code-id-token-token | code id_token token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=zDq2H4snFXtM1&public=true) |
| rp-init-logout-code | code | COMPLETED | 3 | 0 | 0 | 0 | 8 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=L47WNJn73djNL&public=true) |
| rp-init-logout-id-token | id_token | COMPLETED | 3 | 0 | 0 | 0 | 8 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=mYWM78PiQaQhT&public=true) |
| rp-init-logout-id-token-token | id_token token | COMPLETED | 3 | 0 | 0 | 0 | 8 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=a6xqeatHoyKki&public=true) |
| rp-init-logout-code-id-token | code id_token | INCOMPLETE | 3 | 1 | 0 | 0 | 5 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=WqyPqJoADuN2K&public=true) |
| rp-init-logout-code-token | code token | COMPLETED | 3 | 0 | 0 | 0 | 8 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=p01UjFIcPGkVa&public=true) |
| rp-init-logout-code-id-token-token | code id_token token | COMPLETED | 3 | 0 | 0 | 0 | 8 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=XQguxIYxh3yEA&public=true) |
| session-code | code | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=DqZW5Xian9Bpl&public=true) |
| session-id-token | id_token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=nMdDbJGIGLrs2&public=true) |
| session-id-token-token | id_token token | INCOMPLETE | 1 | 1 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=EauQ276p3rK45&public=true) |
| session-code-id-token | code id_token | INCOMPLETE | 1 | 1 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=wXFHiy3ZzAWuu&public=true) |
| session-code-token | code token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=4bvKP53XOSSm5&public=true) |
| session-code-id-token-token | code id_token token | INCOMPLETE | 1 | 1 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=ITLwsqM7aapFU&public=true) |
| backchannel-code | code | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=mgqHoyfVLOIQJ&public=true) |
| backchannel-id-token | id_token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=jXHZTuJy7Vflt&public=true) |
| backchannel-id-token-token | id_token token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=yKNbpNMYFiDNf&public=true) |
| backchannel-code-id-token | code id_token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=n0hFSZyGSsrQP&public=true) |
| backchannel-code-token | code token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=iyRwyn9FXJqEd&public=true) |
| backchannel-code-id-token-token | code id_token token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=qNjLZnaJ8lurp&public=true) |
| frontchannel-code | code | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=4ZBIm0TQ7KVJV&public=true) |
| frontchannel-id-token | id_token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=5ihCpoqCaN3T4&public=true) |
| frontchannel-id-token-token | id_token token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=2fWUkBcdIEZDP&public=true) |
| frontchannel-code-id-token | code id_token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=NqofGPbWCpucm&public=true) |
| frontchannel-code-token | code token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=YqHypD3yWtT9K&public=true) |
| frontchannel-code-id-token-token | code id_token token | COMPLETED | 2 | 0 | 0 | 0 | 0 | [Plan](https://www.certification.openid.net/plan-detail.html?plan=P5AO29DX9RgLx&public=true) |

`COMPLETED` means all expected modules finished; warnings, skips, and review outcomes still require inspection. `INCOMPLETE` includes interrupted, invalid, or internally inconsistent reports. Module counts are recomputed from individual results where available. Missing evidence is never treated as a pass.

For each plan, this report uses the latest available evidence from this run. Rerunning failed jobs can reuse successful plans from earlier attempts; a newer plan attempt replaces its earlier evidence even when its report is missing or invalid.

Results apply to the source commit, build features, client configuration, and deployment tested by this CI run. This report does not establish OpenID certification.
