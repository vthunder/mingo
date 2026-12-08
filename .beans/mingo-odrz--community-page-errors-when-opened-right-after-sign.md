---
# mingo-odrz
title: Community page errors when opened right after sign-in (outerHTML of null)
status: todo
type: bug
priority: normal
created_at: 2026-12-08T15:55:21Z
updated_at: 2026-12-08T15:55:21Z
---

Seen on staging 2026-12-08 (browserid-ng scripts/v2-rehearsal/mingo-post.mjs): going to #/c/cooks straight after signing in sometimes leaves the page without the Join/New post button and shows 'Error: Cannot set properties of null (setting outerHTML)'. A reload fixes it. Intermittent (2 of 5 runs). Likely a render racing the post-sign-in refresh in mingo-web.
