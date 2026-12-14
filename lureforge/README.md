# LureForge gateway templates

Built-in gateway lure templates for the Sable engine. Each file is a
self-contained M365 container page with one shared document, a partial preview,
and the standard hand-off contract. Work templates use function senders only; no
recipient, company or person appears anywhere.

| id | container | sender | document |
| --- | --- | --- | --- |
| `sp-library-generic` | SharePoint document library | Payroll | Payslip — December 2026.pdf |
| `onedrive-shared` | OneDrive Shared with you | Accounts Team | Expenses claim — returned for correction.xlsx |
| `teams-channel-file` | Teams #Operations Files tab | Ops Team | January 2027 rota — draft.xlsx |
| `outlook-attachment` | Outlook reading pane | IT Compliance | Acceptable use policy — acknowledgement.pdf |
| `loop-workspace` | Loop workspace | Project Office | Q1 2027 planning (page, no extension) |

The two artifact-sensitive pairings are deliberate: Outlook carries a PDF
attachment, and Loop carries a page rather than a spreadsheet.

## Contract

The runtime supplies `__LURE_DEST`, `__LURE_CFG`, `__LURE_LINK`, `__LURE_WAIT`,
`__LURE_GO` and `__LURE_REAUTH`. A template never implements them and always
degrades: with none present the Download button disables and calls
`location.assign(__LURE_DEST)`.

Exactly one writer owns `#linkTimer`. The template claims it with `data-lure="1"`
and the engine skips its own countdown when the claim is present.

## Metadata

The leading `<!--LURE {...}-->` comment carries `id`, `name`, `tag`, `desc`,
`accent`, `fields` and `doc`. `doc` is the basename of the matching artifact in
`doc/`. The artifact is also named in a `<meta name="sable-doc">` so the engine's
`/.sable/doc` route can render the full document instead of the gate. Templates
without the meta keep the old behaviour where the lure itself is the document.

## Copy

Payroll, expenses and rota names are seasonal by design; check them each quarter.
The policy is evergreen. Consumer lures are a separate set: personal users have no
org or colleagues, so first names and brands are appropriate there.
