---
# mingo-qt96
title: A first-time sign-in that comes back by full-page redirect shows as signed out
status: completed
type: bug
created_at: 2026-12-09T08:47:28Z
updated_at: 2026-12-09T08:47:28Z
---

Dan, 2026-12-09 on mingo-staging: signed in with an address mingo had not seen; the broker side worked, mingo showed signed out. On a phone the dialog comes back as a full-page redirect, the presentation lands in silentLogin, and silentLogin deliberately registers nobody new.

## Summary of Changes

signIn marks the tab (sessionStorage mingo_signin_pending) before asking for the presentation. silentLogin, meeting a new user with the mark set, carries on to the how-to-appear step through the new finishSignIn (the second half of signIn). Without the mark (FedCM auto sign-in) nothing changes. Not exercised on a real phone redirect.
