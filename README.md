# Chaukidar

**A night watchman for your parents' phone.** An Android app that stops scam links, fake messages and stolen OTP codes, in English,
Urdu and Roman Urdu.

A message says the electricity will be cut tonight, or that a parcel is stuck. The damage happens when someone taps the link or
shares the code. Chaukidar stands between the tap and the damage, and explains the danger in words a parent understands.

By [Abdul Muqeet Abbasi](https://github.com/AbdulMuqeetAbbasi), BS Cyber Security, Islamabad.
[Try to fool it in your browser](https://abdulmuqeetabbasi.github.io/projects/chaukidar.html).

![Four screens of the app: the home screen, a message marked as a scam, a blocked link, and the same warning in Urdu](docs/screens.png)

> **This repository shows parts of the app, not all of it.** You can read how I solved some of the security problems, and run the tests.
> The full app is private. Hiring? I can walk you through the rest in an interview.

## What is in here

| File | The problem it solves |
|---|---|
| [`rule_pack_verifier.dart`](lib/rule_pack_verifier.dart) | New scam rules arrive without an app update. **Even someone who steals my signing key cannot** make the app trust a scam site, delete a rule or freeze the phone |
| [`safe_net.dart`](lib/safe_net.dart), [`hosts.dart`](lib/hosts.dart) | Checking a link must not let an attacker reach the home router. Stops DNS rebinding, and private addresses written as `0x7f000001` or `::ffff:7f00:1` |
| [`link_expander.dart`](lib/link_expander.dart) | Finds where a short link leads **without telling the scammer** that this phone is active |
| [`lookalike.dart`](lib/lookalike.dart) | Knows that `rneezanbank` is a fake `meezanbank`, but that `ubl` is a real bank and not a fake `hbl` |
| [`samples/`](samples) | To read only: how an SMS is caught on Android, and the moon on the home screen that turns red when a scam was stopped |

**Left out on purpose:** the AI model and how it is trained, the 65 scam rules, the list of 426,000 scam sites, the part that adds up
the score, most of the Android guards, and the screens. This is about 1,200 of 33,000 lines.

## What it guards

| Guard | What happens |
|---|---|
| **Links** | Chaukidar is the phone's default browser, so a tapped link is checked first. Known sites open at once. Scam links hit a red screen with a spoken warning |
| **Messages** | WhatsApp and SMS notifications are checked before the chat is opened, even with the app closed |
| **OTP codes** | If someone asks for "the code" within ten minutes of a real OTP, it warns that the account is being stolen |
| **Unknown calls** | An unknown call followed by an OTP is the fake courier trick, so it gives a strong warning |
| **QR codes and screenshots** | Codes are checked before they open. English and Roman Urdu text in pictures is read on the phone |
| **Family** | A son, daughter or parent holds the PIN. Blocked links stay blocked until they say otherwise |
| **Scam Safari** | A swipe game that teaches children and elders to spot the tricks |

Message text is checked on the phone and is not uploaded.

## How it decides

```mermaid
flowchart LR
    M[Message] --> N[Undo the tricks<br/>spaced letters, look-alike letters,<br/>mixed Urdu spellings]
    N --> R[65 scam rules]
    N --> L[Link check<br/>426,000 known scam sites,<br/>look-alike names]
    N --> S[Sender check]
    N --> A[Small AI model<br/>0.4 MB, on the phone]
    R & L & S & A --> V{Score}
    V -->|high| B[Scam, blocked]
    V -->|middle| W[Be careful]
    V -->|low| O[Safe]
```

One strong sign is enough to warn, and several weak ones add up. The AI cannot block a message on its own unless it is very sure
and the message has a link or a phone number. New scams arrive as signed rule files, so the app does not need an update for each one.

## How well does it work?

| Test | Scams caught | Normal messages warned by mistake |
|---|---|---|
| **First look at unseen Roman Urdu messages**, November 2026 | **93.6%** | **4.5%** |
| Real phone inbox, labelled by hand, current version | 9 of 10 | 2.8% of 362 |

- The first row is the fairest number. It was the first version, on 1,042 messages it had never seen. I then fixed the mistakes it
  showed, so a better score on the same messages would no longer prove anything.
- The second row is one phone with only 10 scams in the test part, and I have scored it seven times while improving the app. Read it as
  promising, not as "90%".
- The full app has 952 automated tests. The 16 for the parts in this repository [run on GitHub](../../actions).

The AI model learned from 14,636 messages: public datasets, three datasets used with their owners' permission, invented examples, and
about 1,160 messages from my own phone. [Credits](THIRD_PARTY_NOTICES.md).

## Run the tests

You need [Dart](https://dart.dev/get-dart) 3.13 or newer.

```bash
dart pub get
dart test
```

To try to fool Chaukidar yourself, use the [browser demo](https://abdulmuqeetabbasi.github.io/projects/chaukidar.html).

## What it cannot do

- It works on Android only. iPhones do not let an app check links or read notifications.
- Some apps open links in their own built-in browser. Those links are not checked.
- It sees the text of a notification, not voice notes or pictures inside the chat.
- Pictures with Urdu script cannot be read, only English and Roman Urdu.
- It is not in the Play Store. It was checked mainly on the Android 14 emulator and still needs testing on more phones.

More detail: [what it protects against](docs/SECURITY_MODEL.md) · [work by others](THIRD_PARTY_NOTICES.md)

## Licence

**All rights reserved.** You can read the code here, but you may not use, copy or build on it without my written permission. See
[LICENSE](LICENSE), or ask me: muqeetabdul014@gmail.com.

Work by others keeps its own licence. The look-alike check is ported from [dnstwist](https://github.com/elceef/dnstwist) (Apache 2.0).
