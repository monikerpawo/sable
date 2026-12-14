# LureForge gateway templates

Built-in gateway lure templates for the Sable engine. Each file is a
self-contained M365 container page with one mundane shared document, a partial
preview, and the standard hand-off contract. No recipient, no company and no
person appears anywhere; sharers are function names only.

| id | container | sharer | document |
| --- | --- | --- | --- |
| `sp-library-generic` | SharePoint document library | Project Office | Onboarding Checklist.pdf |
| `onedrive-shared` | OneDrive Shared with you | Accounts Team | Q4 Planning.docx |
| `teams-channel-file` | Teams channel Files tab | IT Service Desk | Project Kickoff Notes.docx |
| `outlook-attachment` | Outlook reading pane | Accounts Team | 2026 Budget.xlsx |
| `loop-workspace` | Loop workspace | Project Office | Team Rota.xlsx |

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
