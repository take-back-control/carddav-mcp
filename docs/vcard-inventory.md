# vCard inventory

Field-by-field account of how `carddav-mcp` handles every property and
parameter of vCard 4.0 (RFC 6350) and vCard 3.0 (RFC 2426), plus common
Apple `X-` properties. The code form of this
table is `src/vcard/registry.rs`; the two must change together.

Three interfaces sit on top of one lossless model (`src/vcard/mod.rs`):

- **Typed fields** on `create_contact` / `update_contact` input and on every
  contact returned by `list_contacts` / `search_contacts`. Each typed field
  owns exactly one property name (two where Apple spells it differently).
- **`properties`** on every returned contact (`list_contacts` and `search_contacts`: only the properties no typed field shows, so some parameters and labels may be missing): the whole card, in order, with
  parameters and decoded values; embedded media by size only. `set_properties` / `remove_properties` on
  input write any property by name, including extensions.
- **`vcard`**: the raw text, returned only for a card that cannot be parsed.

## Patch semantics

| Input | Effect on the stored card |
| --- | --- |
| field omitted | property untouched, byte for byte (folding and line ends aside) |
| field `null`, or `""` / `[]` | every instance of the owned property removed |
| field set | every instance of the owned property replaced, at the position of the first one; an entry of `emails`, `phones`, `impp` or `urls` that equals a stored one keeps the stored property with all its parameters |
| `given_name`, `family_name`, `additional_names`, `name_prefixes`, `name_suffixes` | that component of `N` only; other components kept |
| `organization`, `organization_units` | that part of `ORG` only; `organization: null` removes `ORG` |
| `set_properties` | every stored instance of each listed name replaced by the listed ones; rendered as RFC 6350 and converted to the card's version like a typed field (`PREF=1` becomes `TYPE=PREF` on 3.0, `GENDER` is refused), 3.0-only names written as given on a 3.0 card. Replacement is keyed on the name the caller wrote, with the same stored aliases a typed field owns (`RELATED` also replaces `X-ABRELATEDNAMES`, `ANNIVERSARY` the Anniversary-labelled `X-ABDATE`, `KIND`/`MEMBER` their `X-ADDRESSBOOKSERVER-` forms, `ADR` its `X-ABADR`); companions the conversion produces ride along and never replace anything. `FN` may not be empty, sizes are capped as for typed fields, embedded media must be base64 |
| `remove_properties` | every instance of each listed name removed |
| `version` | work in that version: the card is read in the version its data is in, converted when that differs (removals run before the conversion), and read back in the requested version after the write; see *Versions* |

Removing a grouped property (`item1.EMAIL`) also removes `item1.X-ABLabel` and
`item1.X-ABADR` when nothing else is left in `item1`. A dangling label the
card already had in a group the patch never touched is left alone.

`REV` is set to the write time on every create and update. `PRODID` and `UID`
are written on create and never changed. A typed field and a
`set_properties`/`remove_properties` entry naming the same property in one
call is a conflict and the call is refused before anything is fetched.

## Versions

Create writes vCard 3.0 unless `version: "4.0"` is given, or `version` is left out and
`kind` is `org` or `location`, which only 4.0 has. Update without a
`version` writes the card in the version its data is in: the one whose
rendering has no construct foreign to it, the server's default when both are
clean. Only a card that mixes both versions is converted, to the default one.
Note that vCard 3.0 has no year-less date: the server renders one as
`--MM-DD`, and a write in 3.0 turns that into Apple's `1604-MM-DD` with
`X-APPLE-OMIT-YEAR`, which `birthday` reads back identically but a non-Apple
3.0 client would display as the year 1604. `version` asks for one explicitly,
and the card is converted. Typed input is rendered as RFC 6350 properties and
then converted with the same rules as a whole-card conversion, so a 3.0 card
asked for a 4.0-only field (`gender`, `languages`) is refused by name rather
than silently losing it.

Conversion refuses, by name, anything the target cannot hold; the error lists
every offender so one `remove_properties` fixes the call. The only lossy rule
is parameter ranking: RFC 6350 `PREF=n` ranks every instance and RFC 2426
marks one, so the lowest rank per property becomes `TYPE=PREF` and the others
are dropped.

### What the server stores

Stalwart stores a card's parsed properties, not its bytes, and renders the
VERSION a reader asks for: `Accept: text/vcard; version=4.0` on a GET, or
`<address-data version="4.0"/>` in a REPORT; readers that do not ask get the
server's default (3.0 or 4.0). Rendering adapts syntax (`data:` URI with its comma
escaped as `base64\,` versus `ENCODING=b`, RFC 6868 carets, `CHARSET`, date
forms: basic in 4.0, extended in 3.0 with `--MM-DD` for a year-less date) and
nothing else, so a
card written as 4.0 and read as 3.0 is a `VERSION:3.0` card carrying
`GENDER`, `PREF=1` and `ANNIVERSARY`, and a card written as 3.0 and read as 4.0
carries `TYPE=PREF`. The VERSION line of such a read says
nothing about the data; `vcard::convert::foreign` lists what in a card its
own VERSION does not define, and `normalize` converts those constructs to the
version's own forms (or refuses the lossy ones by name) while leaving every
other property untouched. Extension (`X-`) properties are never foreign by
name; their parameters are judged like everyone's, as the whole-card
converter treats them.

Every write therefore:

1. reads the card in the version its data is in: the default rendering when it
   has nothing foreign, otherwise the other version's rendering if that one is
   clean, otherwise the default one;
2. converts when another version is requested, applies the patch, normalizes;
3. PUTs, then reads the card back **in the version written** and reports that
   readback (`contact`, `version`, `etag`). If the server does not
   serve it in that version, or serves it with foreign constructs, or with
   another UID, the write is undone (a new card is deleted; an updated card
   gets its previous rendering PUT back under the new `ETag`) and the call
   fails saying what the server did. A served property set that differs from
   the written one (a property dropped or added) is reported in `warnings`;
4. after a 4.0 write, also reads the 3.0 rendering and, when it carries
   foreign constructs, says so in `warnings`: this is what every reader of 3.0
   receives. A server that keeps the
   version answers the 3.0 request with 4.0 and produces no warning.

`list_contacts`, `search_contacts` and `get_contact` take the same optional
`version` and return the server's rendering in it; without one they return
the default rendering, which is what other clients see.

## RFC 6350 §6 properties

Kind: **text** (escaped), **raw** (URI, date, base64; no escaping),
**list** (comma separated), **structured** (semicolon components).
Typed: the input/output field, or `properties` when there is none.

| Property | Kind | Typed field | 3.0 form | Notes |
| --- | --- | --- | --- | --- |
| `BEGIN` / `END` | | | same | Never in `properties`. Nested `AGENT` cards are kept verbatim. |
| `SOURCE` | raw | `properties` | same | |
| `KIND` | text | `kind` | `group` → `X-ADDRESSBOOKSERVER-KIND`; on a whole-card conversion `individual` is dropped as the default and other kinds are **refused**; the typed `kind` field on a 3.0 card refuses anything but `group` | Both spellings read as `kind`. Apple treats any value of the X- property as a group. |
| `XML` | text | `properties` | **refused** | |
| `FN` | text | `full_name` | same | Required on create; cannot be cleared. |
| `N` | structured(5) | `given_name`, `family_name`, `additional_names`, `name_prefixes`, `name_suffixes`; read also `name` | same | Always written on create (RFC 2426 requires it). `SORT-AS` ↔ `SORT-STRING`. |
| `NICKNAME` | list | `nicknames` | same | |
| `X-PHONETIC-FIRST-NAME`, `X-PHONETIC-LAST-NAME`, `X-MAIDENNAME` | text | `phonetic_given_name`, `phonetic_family_name`, `maiden_name` | same | Apple's names for them. |
| `PHOTO` | raw | `photo` (`uri` or `data_base64` + `media_type`) | `ENCODING=b;TYPE=JPEG` ↔ `data:image/jpeg;base64,` | `MEDIATYPE` ↔ `TYPE`. Read reports `inline_bytes`; in `properties` embedded data is replaced by `<N base64 bytes omitted>`; no tool returns the bytes, and writing that placeholder back is refused. |
| `BDAY` | raw | `birthday` (`YYYY-MM-DD` or `--MM-DD`) | `1996-04-15`; year-less as `BDAY;X-APPLE-OMIT-YEAR=1604:1604-04-15` | 4.0 writes basic ISO `19960415` / `--0415`. Read normalizes both. `VALUE=text` is not a date. A stored time part upgrades to basic form (`19960415T090000Z`) and is **refused** downgrading. |
| `ANNIVERSARY` | raw | `anniversary` | `itemN.X-ABDATE` + `itemN.X-ABLabel:_$!<Anniversary>!$_` | Only the Anniversary-labelled `X-ABDATE` is removed or replaced; other `X-ABDATE` stay, though `anniversary` and a `set_properties` entry for `X-ABDATE` in one call are refused as a conflict. A time part is **refused** downgrading. |
| `GENDER` | structured(2) | `gender` (`sex`, `identity`) | **refused** | |
| `ADR` | structured(7) | `addresses` | same | `LABEL` parameter ↔ grouped `LABEL` property, text moved verbatim (RFC 6350 §6.3.1 keeps `\n` escapes inside the parameter). `country_code` is `X-ABADR`. `label` is `X-ABLabel`. |
| `TEL` | text (`VALUE=uri` → raw) | `phones` (`value`, `types`, `preferred`, `label`) | same | `PREF=1` ↔ `TYPE=PREF`. A value starting with `tel:` is written as `VALUE=uri`; no `tel:` is added to others. Downgrading a `VALUE=uri` phone keeps the number, drops `tel:` and writes `;ext=102` as ` ext. 102`. |
| `EMAIL` | text | `emails` | `TYPE=INTERNET` added | `INTERNET` dropped on upgrade (RFC 2426 default). |
| `IMPP` | raw | `impp` | same (RFC 4770) | |
| `LANG` | raw | `languages` | **refused** | `PREF=n` is the list order. |
| `TZ` | text (`VALUE=utc-offset`/`uri` → raw) | `properties` | `-05:00` ↔ `VALUE=utc-offset:-0500` | Text zones get `VALUE=text` in 3.0. |
| `GEO` | raw (4.0) / structured(2) (3.0) | `properties` | `lat;lon` ↔ `geo:lat,lon` | |
| `TITLE` | text | `title` | same | |
| `ROLE` | text | `role` | same | |
| `LOGO` | raw | `properties` | as `PHOTO` | |
| `ORG` | structured(n) | `organization`, `organization_units` | same | `SORT-AS` on `ORG` is refused downgrading. |
| `MEMBER` | raw | `members` | `X-ADDRESSBOOKSERVER-MEMBER` | Read and written as the `uid` of the contact. A card with `X-ADDRESSBOOKSERVER-KIND` keeps the X- spelling in 4.0 as well. |
| `RELATED` | raw / text | `related` (`value`, `types`, `label`, `uri`) | `itemN.X-ABRELATEDNAMES` + `itemN.X-ABLabel` | Text relations with at most one type convert, with parameters such as `LANGUAGE`; a URI relation, several types, or a type that an existing label does not say are **refused** downgrading. Types ↔ Apple labels: parent, sibling, child, spouse, sweetheart (Partner), friend, co-worker/colleague, assistant, manager; neither type nor label gives Apple's `Other`. |
| `CATEGORIES` | list | `categories` | same | |
| `NOTE` | text | `note` | same | |
| `PRODID` | text | read only (`properties`) | same | `-//carddav-mcp//EN` on create. |
| `REV` | raw | read `rev` | same | Set on every write. |
| `SOUND` | raw | `properties` | as `PHOTO` | |
| `UID` | raw | `uid` | same | Generated on create; must match on update. |
| `CLIENTPIDMAP` | structured(2) | `properties` | **refused** | |
| `URL` | raw | `urls` | same | |
| `VERSION` | | `version` | | Written first. 2.1 and unknown versions are rejected on read. |
| `KEY` | raw | `properties` | as `PHOTO` (`PGP` ↔ `application/pgp-keys`) | |
| `FBURL`, `CALADRURI`, `CALURI` | raw | `properties` | same (RFC 2739) | |
| `X-*` (any) | text | `properties` | same | Preserved verbatim in both directions. |

## RFC 2426 §3 properties absent from RFC 6350

| Property | Upgrade to 4.0 |
| --- | --- |
| `NAME`, `PROFILE`, `MAILER`, `CLASS`, `AGENT` | **refused** when non-empty; an empty instance (`MAILER:` on Apple exports) is dropped as carrying nothing |
| `LABEL` | `LABEL` parameter on the `ADR` sharing its group; refused with no such `ADR` |
| `SORT-STRING` | `SORT-AS` on `N`; refused with no `N` |

## RFC 6350 §5 parameters

| Parameter | 3.0 ↔ 4.0 |
| --- | --- |
| `LANGUAGE` | kept |
| `VALUE` | kept; `VALUE=text` on a URI property decodes as text, `VALUE=uri` on a text property as raw |
| `PREF` | 4.0 `PREF=1` ↔ 3.0 `TYPE=PREF`; lower ranks dropped downgrading (documented loss) |
| `ALTID`, `PID` | **refused** downgrading |
| `TYPE` | kept, case preserved; `PREF` and `INTERNET` members handled above; 2.1 bare tokens (`;HOME`) read as `TYPE=HOME` |
| `MEDIATYPE` | ↔ `TYPE` on `PHOTO`/`LOGO`/`SOUND`/`KEY`; refused on any other property downgrading |
| `CALSCALE` | `gregorian` dropped; anything else refused downgrading |
| `SORT-AS` | on `N` ↔ `SORT-STRING` (one value; several are refused downgrading); on `ORG` refused downgrading |
| `GEO`, `TZ` (parameters) | **refused** downgrading |
| `LABEL` | on `ADR` ↔ grouped `LABEL` property |
| 3.0 `ENCODING=b` | ↔ `data:` URI on media; any other encoding refused upgrading |
| 3.0 `CHARSET` | dropped upgrading (UTF-8 is mandatory in both) |
| 3.0 `CONTEXT` | **refused** upgrading |
| RFC 6868 `^` escapes | vCard 4.0 only: decoded on read, encoded on write. A 3.0 parameter value is byte for byte, with line breaks removed on write; one with a double quote is **refused** in `set_properties` and downgrading, because 3.0 cannot escape it. |
| quoting | original quoting preserved; values containing `;` `,` `:` are quoted |

## Apple extensions

| Property | Handling |
| --- | --- |
| `itemN.X-ABLabel` | Read as `label` of the property sharing its group, built-in form `_$!<Spouse>!$_` decoded. Written when a typed entry carries `label`; a label the card already had keeps its stored form. Removed with the last property of its group. |
| `itemN.X-ABADR` | `country_code` on `addresses`; written lower-case. Companion like `X-ABLabel`. |
| `X-ABRELATEDNAMES` | `related` in 3.0 (see `RELATED`). |
| `X-ABDATE` | `anniversary` when labelled Anniversary; otherwise `properties`. |
| `X-APPLE-OMIT-YEAR=1604` | Year-less date in 3.0; read as no year, written for `--MM-DD` input. |
| `X-ADDRESSBOOKSERVER-KIND`, `-MEMBER` | 3.0 forms of `KIND` and `MEMBER`. |
| `X-SOCIALPROFILE`, `X-ABCROP-RECTANGLE`, `X-ADDRESSING-GRAMMAR`, `X-IMAGEHASH`, anything else | Preserved verbatim; parameters and quoting as read. |

## Syntax

- Unfolding accepts `CRLF` and bare `LF` (Stalwart serves bare `LF`), strips a
  BOM, and skips empty lines. Parameters folded across a line break (Apple
  does this on `PHOTO`) are unfolded before parsing.
- Output is `CRLF` with 75-octet folding on UTF-8 boundaries.
- Text values escape `\` `,` `;` and newlines; URI, date and base64 values are
  written raw with line breaks stripped. Both block property injection through
  any caller-supplied value, including parameter values and labels.
- Property and group names are case-preserved and compared case-insensitively.

## Limits

| What | Limit |
| --- | --- |
| text field | 4 KiB; `note` 64 KiB |
| values per list field | 64 |
| embedded photo (base64) | 192 KiB |
| `set_properties` / `remove_properties` entries | 128 each |
| created card | 256 KiB |
| update | may grow the stored card by at most 256 KiB |
