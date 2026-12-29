# What Chaukidar protects, and what it cannot

This is about the whole app. Most names below belong to code that is not in this
repository; the rule pack check is in `lib/rule_pack_verifier.dart`.

## What is protected, and by what

| Attack | Defence |
|---|---|
| Another app opens Setup to replace the guardian PIN | `MainActivity` ignores start routes from outside; `/setup` and `/settings/advanced` need a fresh PIN unlock; `PinService.setPin` needs the old PIN |
| Guessing the PIN | Hashed (PBKDF2), easy PINs refused, waits grow to one hour and are remembered for a day |
| Scam text dressed up as a voice note, a summary or a repeat | Voice notes are a typed field from our own service; summaries are matched as a whole line; only text that adds nothing new is dropped |
| Scam page on a real site (Google Docs, Drive, GitHub), or behind a redirect | Never opened without asking: `LinkActivity.isTrusted`, `UrlUtils.embeddedLink`, `userContentLinks` in `domains.json` |
| A server that answers slowly to hold up the guard | Verdict from facts on the phone first, then one time limit per message for all look-ups (`OnlineBudget`) |
| A guard is switched off during a scam call | `GuardWatchdog`: warning on its own channel, spoken in the daytime, SMS to the guardian (direct APK) |
| A scan crashes | Tried three times, then "this message could not be checked" is shown |
| Screen sharing during a scam call | PIN, history, SMS inbox, setup and Link Guard are black for the other side |
| A bad or stolen rule pack | Signed; and shipped rules can only gain wording, never lose it |

## What it cannot do

- **Uninstall, "Force stop" and "Clear data".** Android stops all code of the
  app first, so nothing can warn. The next SMS or app start does not help
  either, because there is no app or no memory of the old state. Only a managed
  (device owner) phone can prevent this.
- **A rooted phone.** Stored history is private to the app but not encrypted
  separately. Someone with root can read it.
- **The Play version cannot send SMS** (store policy), so the guardian is not
  told by text when protection is switched off there; the warning on the phone
  still appears.
- **Watchdog delay.** Losing Notification access is noticed within seconds. The
  default browser and muted alerts are noticed at the next SMS, app start or
  hourly check, and Android may delay that check while the phone sleeps.
- **It is not a perfect scam detector.** The measured rates are on the
  [first page](../README.md#how-well-does-it-work).
