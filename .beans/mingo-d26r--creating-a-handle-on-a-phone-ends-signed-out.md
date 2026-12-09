---
# mingo-d26r
title: Creating a handle on a phone ends signed out
status: completed
type: bug
created_at: 2026-12-09T09:40:22Z
updated_at: 2026-12-09T09:40:22Z
---

Dan, 2026-12-09 on mingo-staging, phone: after choosing handle test1 the dialog redirected out and back, and mingo showed signed out. The handle was claimed; session.email was only set after signInAsHandle returned, which never happens across a full-page redirect, and the handle's presentation coming back is (rightly) refused by /session/from-presentation.

## Summary of Changes

finishSignIn records the handle as the signed-in identity right after /claim_handle, before the dialog opens. silentLogin marks the handle ready in this browser when the returning presentation is for that handle. Not exercised on a real phone.
