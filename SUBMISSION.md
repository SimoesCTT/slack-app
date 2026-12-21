# Slack Marketplace — gate-check and exact submission steps

Checked 2026-12-22 against Slack's official developer docs (docs.slack.dev,
the successor to api.slack.com docs). Nothing has been created in Americo's
name; every step below marked **Americo** needs his Slack account/workspace.

## Gate-check findings

- **Account/workspace needed:** creating an app requires signing in at
  https://api.slack.com/apps with a Slack workspace you can create apps in
  (a free development workspace you own is safest; some workspaces restrict
  app creation/installs to admins). App creation itself is free.
  Manifest creation: https://docs.slack.dev/app-manifests/configuring-apps-with-app-manifests/
- **Public distribution first:** before Marketplace review, activate public
  distribution (Manage Distribution checklist: OAuth redirect URL set, HTTPS
  on all request URLs, no hard-coded workspace info). Other workspaces can
  then install via OAuth v2; this is the pilot path to reach the install
  threshold. Slack's API terms treat the Marketplace as the channel for
  commercial distribution, so unlisted distribution is for piloting.
- **Install threshold (the hard gate):** the review guide and guidelines
  still state **10+ active workspaces** (used in past 28 days, sandboxes
  excluded) and guidelines add **20 monthly active users**; submissions below
  the threshold are blocked. Note a conflict: Slack's Aug 2025 changelog and
  a later developer blog say the requirement drops to **5** active workspaces.
  Plan for 10, verify the number shown in the submission flow at the time.
  https://docs.slack.dev/slack-marketplace/slack-marketplace-review-guide/
  https://docs.slack.dev/slack-marketplace/slack-marketplace-app-guidelines-and-requirements
- **Review:** automated checks, then preliminary review up to 10 business
  days, functional review up to 10 weeks for new submissions (6 weeks for
  updates). No expedition. A demo video (install, OAuth, setup, end-to-end
  use, uninstall) is required for new submissions; test-account credentials
  for any connected service must be supplied (none here beyond the app
  itself — reviewers install it themselves; they cannot use your workspace).
- **Listing assets required:** unique name (don't lead with "Slack"), short
  description ≤10 words, long description, icon, screenshots 1600×1000 px
  (8:5, JPG/PNG <2 MB), optional 30–90 s public YouTube video (captions on,
  ads off), pricing model, category.
- **Public pages required (no login, real web pages — not PDFs/repos):**
  landing page made for the app (overview, how it works, Add to Slack path,
  post-install next steps, privacy link), privacy policy (data collected,
  use, retention, access/transfer/deletion, contact email/form), support
  page (contact without creating an account; respond within 2 business
  days). Drafts are in `docs/` — they must be hosted at public HTTPS URLs
  on a domain Americo controls before submitting.
- **Security review:** least-privilege granular scopes with a justification
  per scope (here: `commands` to receive slash commands, `chat:write` to
  post alerts — no history/file/user scopes, so no enhanced review);
  OAuth `state` parameter required; tokens stored securely, never logged or
  exposed; TLS 1.2+ everywhere; every Slack request verified via signing
  secret (Bolt does this) or mTLS; Socket Mode apps are not Marketplace
  eligible — public HTTPS endpoints only. Slack may run an advanced security
  review at any point after submission.
  https://docs.slack.dev/authentication/verifying-requests-from-slack/
- **Unsuitable categories to stay clear of:** remote server execution via
  Slack (hence UniC is check-only and `/ctt-unic run` is refused), message
  export/backup, destructive tools, financial/crypto transactions in Slack,
  training LLMs on Slack data, coded workflows. Constantine is read-only
  status, which keeps it clear of control/actuation concerns.
- **Fees/billing:** no listing or review fee is stated in the official
  guidelines/review guide. You may charge for the app (Paid / trial / free
  and paid / free / included with subscription) and must handle payments
  securely with transparent billing; charging before approval is allowed.
  This app is free in Slack; full products sell via Payhip/Stripe links.
  Hosting the HTTPS endpoint is Americo's own cost — no Slack fee.
- **Licence constraints:** distributing via the Marketplace means agreeing to
  the App Developer Policy, Slack Marketplace Agreement (takes effect on
  submission), Security Review, API Terms of Service and Brand Guidelines.
  Nothing in the guidelines requires an open-source licence for the app code;
  the repo stays Source-Available Licence 1.0. Post-approval: keep listing
  accurate, support responsive, add an app collaborator, resubmit for
  substantial changes, keep the app published and in use or face delisting.
- **Slash commands:** unique names (hence `ctt-` prefix), help text, ephemeral
  replies preferred — all done in this build.

## Exact steps (Americo, in order)

1. **Host the app** on a public HTTPS host (TLS 1.2+): build the Dockerfile,
   set env from `.env.example` (signing secret comes in step 3; webhook
   secrets you invent). Note the host name, e.g. `slack.simoesctt.example`.
2. **Host the public pages** (`docs/index.html`, privacy, support) at public
   HTTPS URLs on a domain you control; fix the Add to Slack link after step 5.
3. **Create the app:** sign in at https://api.slack.com/apps with your
   development workspace → Create New App → From a manifest → paste
   `manifest.yaml` with `YOUR-HOST` replaced → Create. Copy the **Signing
   Secret**, **Client ID** and **Client Secret** (Basic Information) into
   the host's env (`SLACK_SIGNING_SECRET`, `SLACK_CLIENT_ID`,
   `SLACK_CLIENT_SECRET`) and restart. Upload an app icon (Basic Information;
   manifest cannot carry it).
4. **Install to your workspace** (OAuth & Permissions → Install to Workspace)
   and test all six commands plus one webhook alert end to end, including
   uninstall/reinstall.
5. **Activate public distribution:** Manage Distribution → complete the
   checklist (redirect URL, HTTPS everywhere, remove hard-coded info) →
   Activate Public Distribution. Put the Add to Slack button on the landing
   page.
6. **Pilot to the threshold:** get the app installed and actively used in
   10+ active workspaces (verify if the flow now says 5) with 20+ monthly
   active users. Do not submit before this — submission is blocked below it.
7. **Prepare listing assets:** screenshots 1600×1000 of real command/alert
   output, short description ≤10 words (e.g. "Ops audits and alerts:
   packages, SQL, servers, robots"), demo video of install→OAuth→use→
   uninstall, scope justifications (`commands`, `chat:write` as above).
8. **Submit:** app settings → Submit to the Slack Marketplace → complete
   listing, security & compliance, testing information → Submit App for
   Review. Expect up to 10 business days preliminary + up to 10 weeks
   functional. Address feedback in the submission flow; publish when approved.
9. **Post-approval:** add a collaborator, keep support within 2 business
   days, resubmit for substantial changes.

## Blocked on

Americo's Slack workspace/account (step 3), a public HTTPS host + domain for
the app and pages (steps 1–2), and 10 active pilot workspaces (step 6).
No account was created and nothing was submitted by Finch.
