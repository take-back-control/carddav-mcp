# Contact model

Contacts are vCards, and an update keeps everything it does not change. Every returned contact has
typed fields (`full_name`, `given_name`, `emails`, `phones`, `addresses`,
`birthday`, `anniversary`, `organization`, `related`, `photo`, ...), a
`properties` list holding the whole card with parameters. In `list_contacts`,
`search_contacts` and `sync_contacts` that list holds only the properties no typed field shows;
details such as a chat service or a custom label may be missing, and
`get_contact` returns the whole card. Lists also cut a text such as a note at
1,000 characters and say how much is missing. The bytes of an embedded photo, logo or
sound are left out and only their size is given. A card that cannot be parsed
comes back as text in `vcard`, with `parse_error`.

`create_contact` writes vCard 3.0 by default, which is what Apple and most
CardDAV clients expect, or RFC 6350 vCard 4.0 with `version: "4.0"`.
A new contact with `kind` `org` or `location` is written as 4.0 when `version` is left out.
`update_contact` changes only the fields it is given: omitted fields keep
their stored value, `null` removes one, and every property the call does not
name (`PHOTO`, `ADR`, `X-ABRELATEDNAMES`, unknown extensions) is preserved as
stored. Birthdays and anniversaries take `YYYY-MM-DD` or `--MM-DD` for an
unknown year. Any other property can be written by name through
`set_properties` and `remove_properties`. Converting a card between versions
is explicit and refuses, rather than drops, properties the target cannot hold.

`list_contacts` returns up to 100 cards per call in href order with a
`next_cursor` for the following page, `complete` when none follows and
`missing` for members listed but not returned; the cursor is bound to the
address book and reports when the book changed under it. `get_contact` fetches
one card by href with its `ETag`, in the server's default vCard rendering or
the `version` asked for.

Shared address books, their `rights` and `sync_contacts` are described in
[sharing and sync](sharing-and-sync.md).

Stalwart stores a card's properties, not its bytes, and renders the vCard
version each reader asks for, its own default for readers that do not ask. A write is
therefore read back in the version it was written in before it is reported,
and undone if the server does not serve it so; a 4.0 result says in
`warnings` which parts, new with that write, 3.0 readers may not show. An update
without `version` writes the version the data is in, so nothing else in the
card is converted. One that sets a date without a year or a link to a person is
written as 3.0 where the card allows it, because most apps show only that form. `list_contacts`
and `search_contacts` take an optional `version` for the rendering returned.
[docs/vcard-inventory.md](vcard-inventory.md) lists every property and
parameter of both RFCs with its handling, and how versions behave on the server.
