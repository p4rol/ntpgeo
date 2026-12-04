# Writing

The rules for text that operators read and act on: the help, the screen labels,
the reports, the man pages, the messages and the CHANGELOG. They are taken from
ASD-STE100 (Simplified Technical English): its writing rules, not its
dictionary. In place of the dictionary, ntpgeo has its own glossary. The tests
named below hold the text to the rules.

## Where the rules apply

| Rule | Man-page steps | DIAGNOSTICS, CAVEATS, `ntpgeoctl.8`, `ntpgeo.conf.5` | Help | Labels, Health notes | CHANGELOG |
|---|---|---|---|---|---|
| One word, one meaning | yes | yes | yes | yes | yes |
| One instruction per step, as a command | yes | | keys | | |
| Condition before action | yes | yes | yes | | |
| Steps of at most 20 words | yes | | | | |
| Sentences of at most 25 words | yes | yes | yes | | new entries |
| At most three nouns in a row | yes | yes | yes | yes | yes |

DIAGNOSTICS entries are not steps: each gives the cause, then the action as a
command. Labels and Health notes are fragments sized to the screen, so only the
word rules apply to them. The rest of `ntpgeo.8` keeps to the word rules; its
sentence length is not yet checked, and it is shortened as it is rewritten.
The descriptions in `ntpgeo.fish` and `ntpgeoctl.fish`, which fish shows
beside each completion, count as help. The rules do not apply to the developer documents in
`docs/`, code comments, identifiers, SQL or test names, where precision comes
first. Old CHANGELOG entries stay as they were written.

## The rules

- **One word, one meaning.** The glossary is "Words used" in `ntpgeo.8`
  (READING THE REPORTS). Each term there has one meaning, and each meaning has
  one term. A new term goes into the glossary in the same change. A word that
  was given up goes into [Retired words](#retired-words).
- **Steps.** A numbered step gives one instruction, as a command ("Stop
  ntpgeo."), in at most 20 words. A condition comes first ("If the package is
  signed, copy ..."). What the step does, and what to expect, follow its
  command as a separate paragraph.
- **Sentences.** A descriptive sentence has at most 25 words. Split at "and",
  "so" or ";" when the parts are separate facts.
- **Nouns.** At most three nouns in a row: "capture channel closed", not
  "capture poll descriptor error".
- **Voice.** Instructions are active: "Run `rcctl stop ntpgeo`", not "ntpgeo
  should be stopped".
- **Messages.** The log line says briefly what happened, in OpenBSD's style.
  When the operator can act on it, DIAGNOSTICS in `ntpgeo.8` gives the message,
  its cause, and the action as commands.
- **CHANGELOG.** The bold lead says what changed for the operator. One change
  per bullet; the "Tests:" bullet may be longer.
- **Spelling.** UK spelling in everything people read. Names that cannot change
  stay as they are.

## Checks

| Rule | Checked by |
|---|---|
| Retired words stay out of the code's strings, the man pages and the README | `tests/test_docs.sh` |
| Numbered steps in the three man pages: one sentence, at most 20 words | `tests/test_man.sh` |
| DIAGNOSTICS, CAVEATS, `ntpgeoctl.8` and `ntpgeo.conf.5`: sentences of at most 25 words | `tests/test_man.sh` |
| Help sentences: at most 25 words | `tests/test_help.sh` |
| The current CHANGELOG entry: sentences of at most 25 words, but for "Tests:" | `tests/test_cli.sh` |
| DIAGNOSTICS, `tests/diagnostics.list` and the program's messages agree | `tests/test_man.sh` |

`tests/sentence_check.awk` counts the words for the length checks, and
`tests/man_prose.awk` gives it a man page's prose without the macros and
displays.
`tests/test_docs.sh` also checks that the limits above are the limits the tests
use. No test can tell which new message an operator can act on: when you add
one, add its entry to DIAGNOSTICS and to `tests/diagnostics.list`. The check
then keeps the two in step with the code.

## Retired words

Matched without regard to case. In the code, only string literals count;
comments, identifiers and the documents in `docs/` may keep these words.

| Retired | Use | Why |
|---|---|---|
| `address uniques` | addresses | A second name for addresses. |
| `mode3` | requests ("mode 3" when explaining the protocol) | A second name for requests. |
| `req/sec` | packets/sec or requests/sec, as counted | `rate` counted packets under this label. |
| `req/min` | packets/min or requests/min, as counted | As `req/sec`. |
| `QPS` | requests/sec | A second name for the request rate. |
| `source population` | address population | Sources are addresses. |
| `sources=` | addresses= or associations= | The counts were of addresses, or of addresses within one run. |
| `source-weighted` | association-weighted | One vote per address within one run. |
| `top-source` | top-address | Sources are addresses. |
| `request/source` | requests per association | As `source-weighted`. |
| `packets/source` | packets per address | Sources are addresses. |
| `source buckets` | address buckets | Sources are addresses. |
| `sources match` | addresses match | Sources are addresses. |
| `source history` | address history | Sources are addresses. |
| `requests by country` | packets by country | `countries` counts packets. |

The page is still called Sources: it lists addresses, and the glossary says so.

## Examples

| Before | After |
|---|---|
| To install a new version, stop ntpgeo, then remove the old package and add the new one. | 1. Stop ntpgeo. 2. Remove the old package. 3. Add the new package. |
| Average req/sec: 2.50 (for a count of packets) | Average packets/sec: 2.50 |
| Observed address uniques=11 ... mode3 requests=1000 | Observed addresses=11 ... requests=1000 |
