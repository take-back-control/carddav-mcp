//! Enumerate an address book page by page, and fetch one card by href.
//!
//! `CardDAV` has no server-side paging: an `addressbook-query` returns every
//! matching card. A page here is built from a cheap listing instead: one
//! `PROPFIND` returns every member's href and `ETag` (no bodies), the hrefs
//! are sorted, the page is the first `limit` hrefs after the cursor, and only
//! those bodies are fetched with `addressbook-multiget`.
//!
//! The cursor is the last href of the page, wrapped with the address book it
//! belongs to and the book's `getctag` at the time, and encoded opaquely. A
//! card is therefore returned at most once per enumeration, every card that
//! exists throughout is returned exactly once, and a cursor presented against
//! another book is refused. A card created while the enumeration runs is
//! returned when its href sorts after the cursor and missed when it sorts
//! before; the result says whether the book changed since the cursor was
//! issued, so a caller that needs a complete picture of a moving book can
//! start again.

use rmcp::ErrorData;
use serde::{Deserialize, Serialize};

use crate::carddav_client::{BookListing, CardDavClient, ContactRef, DavContact};
use crate::contact_write::map_carddav_err;
use crate::vcard::Version;

/// Largest page; `list_contacts` clamps `limit` to it.
pub const MAX_PAGE: usize = 100;
const CURSOR_PREFIX: &str = "c1.";
const MAX_CURSOR_CHARS: usize = 4096;

/// Where an enumeration stands: the book (as a path on this server), the
/// last href returned and the book's `getctag` when the enumeration began.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub book: String,
    pub after: String,
    pub ctag: Option<String>,
}

impl Cursor {
    /// Opaque, URL-safe text. Hex over JSON: the caller only passes it back.
    pub fn encode(&self) -> String {
        let json = serde_json::to_string(self).unwrap_or_default();
        format!("{CURSOR_PREFIX}{}", hex::encode(json))
    }

    pub fn decode(text: &str) -> Result<Self, ErrorData> {
        let invalid = || ErrorData::invalid_params("`cursor` is not one this server issued", None);
        if text.len() > MAX_CURSOR_CHARS {
            return Err(invalid());
        }
        let body = text.strip_prefix(CURSOR_PREFIX).ok_or_else(invalid)?;
        let bytes = hex::decode(body).map_err(|_| invalid())?;
        serde_json::from_slice(&bytes).map_err(|_| invalid())
    }
}

/// One page of hrefs cut from a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub refs: Vec<ContactRef>,
    pub next: Option<Cursor>,
    /// Members in the book when the listing was taken.
    pub total: usize,
    /// The book's `getctag` differs from the one recorded when the
    /// enumeration began, so cards may have been added or removed since.
    /// The cursor carries that first `ctag` forward, so once true this stays
    /// true for the rest of the enumeration.
    pub changed_since_cursor: bool,
}

pub fn book_key(href: &str) -> &str {
    href.trim_end_matches('/')
}

/// Refuse a cursor that names another book. Called before any request is
/// made with the cursor.
pub fn check_book(cursor: Option<&Cursor>, book_path: &str) -> Result<(), ErrorData> {
    if let Some(cursor) = cursor
        && book_key(&cursor.book) != book_key(book_path)
    {
        return Err(ErrorData::invalid_params(
            "`cursor` was issued for another address book",
            None,
        ));
    }
    Ok(())
}

/// Cut the page after `cursor` from `listing`. `book_path` is the book as a
/// path on this server; the cursor must name the same one. `limit` is
/// clamped to `1..=MAX_PAGE`.
pub fn page(
    listing: &BookListing,
    book_path: &str,
    cursor: Option<&Cursor>,
    limit: usize,
) -> Result<Page, ErrorData> {
    check_book(cursor, book_path)?;
    let limit = limit.clamp(1, MAX_PAGE);
    let mut members: Vec<&ContactRef> = listing.members.iter().collect();
    members.sort_by(|a, b| a.href.cmp(&b.href));
    members.dedup_by(|a, b| a.href == b.href);
    let total = members.len();
    let after = cursor.map(|cursor| cursor.after.as_str());
    let remaining: Vec<&ContactRef> = members
        .into_iter()
        .filter(|member| after.is_none_or(|after| member.href.as_str() > after))
        .collect();
    let has_more = remaining.len() > limit;
    let refs: Vec<ContactRef> = remaining.into_iter().take(limit).cloned().collect();
    // The enumeration's first ctag travels in every later cursor, so the
    // change flag compares against the start, not the previous page.
    let origin_ctag = cursor.map_or_else(|| listing.ctag.clone(), |cursor| cursor.ctag.clone());
    let next = if has_more {
        refs.last().map(|last| Cursor {
            book: book_key(book_path).to_owned(),
            after: last.href.clone(),
            ctag: origin_ctag.clone(),
        })
    } else {
        None
    };
    let changed_since_cursor = cursor.is_some_and(|_| origin_ctag != listing.ctag);
    Ok(Page {
        refs,
        next,
        total,
        changed_since_cursor,
    })
}

/// A page of contacts with their bodies, as the tool returns it.
#[derive(Debug)]
pub struct PageOutput {
    pub contacts: Vec<DavContact>,
    pub next_cursor: Option<String>,
    pub total: usize,
    pub ctag: Option<String>,
    pub changed_since_cursor: bool,
    /// Members of this page the server listed but did not return a body
    /// for: deleted between the listing and the fetch, or named differently
    /// by the server in the two responses.
    pub missing: usize,
}

/// List, cut, fetch. The cursor is checked against the book before any
/// request. A member that vanished between the listing and the multiget is
/// counted in `missing`.
pub async fn list_page(
    client: &CardDavClient,
    token: &str,
    book_href: &str,
    cursor: Option<&str>,
    limit: usize,
    version: Option<Version>,
) -> Result<PageOutput, ErrorData> {
    let book_path = client.href_path(book_href).map_err(map_carddav_err)?;
    let cursor = cursor.map(Cursor::decode).transpose()?;
    check_book(cursor.as_ref(), &book_path)?;
    let listing = client
        .list_contact_refs(token, book_href)
        .await
        .map_err(map_carddav_err)?;
    let page = page(&listing, &book_path, cursor.as_ref(), limit)?;
    let hrefs: Vec<String> = page.refs.iter().map(|r| r.href.clone()).collect();
    let contacts = client
        .multiget_contacts(token, book_href, &hrefs, version)
        .await
        .map_err(map_carddav_err)?;
    let missing = hrefs.len().saturating_sub(contacts.len());
    Ok(PageOutput {
        contacts,
        next_cursor: page.next.map(|cursor| cursor.encode()),
        total: page.total,
        ctag: listing.ctag,
        changed_since_cursor: page.changed_since_cursor,
        missing,
    })
}

/// One card by href, rendered in `version` when given. The href must be on
/// this server's DAV origin (the client refuses any other); the server's own
/// permissions decide the rest and a 404 or 403 is reported as such.
pub async fn fetch(
    client: &CardDavClient,
    token: &str,
    contact_href: &str,
    version: Option<Version>,
) -> Result<DavContact, ErrorData> {
    client
        .get_contact(token, contact_href, version)
        .await
        .map_err(map_carddav_err)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::fake_stalwart::FakeStalwart;
    use crate::vcard::VCard;
    use std::collections::BTreeSet;

    const BOOK: &str = "/dav/card/u/default/";
    const OTHER_BOOK: &str = "/dav/card/u/other/";
    const TOKEN: &str = "test-token";

    fn listing_of(hrefs: &[&str], ctag: &str) -> BookListing {
        BookListing {
            ctag: Some(ctag.to_owned()),
            members: hrefs
                .iter()
                .map(|href| ContactRef {
                    href: (*href).to_owned(),
                    etag: Some("\"e\"".to_owned()),
                })
                .collect(),
        }
    }

    #[test]
    fn cursor_round_trips_and_rejects_tampering() {
        let cursor = Cursor {
            book: "/dav/card/u/default".to_owned(),
            after: "/dav/card/u/default/00b2.vcf".to_owned(),
            ctag: Some("\"376884\"".to_owned()),
        };
        let text = cursor.encode();
        assert!(text.starts_with("c1."));
        assert_eq!(Cursor::decode(&text).unwrap(), cursor);
        for bad in [
            "",
            "c1.",
            "c1.zz",
            "c2.00",
            &text[..text.len() - 2],
            "plain",
        ] {
            let error = Cursor::decode(bad).unwrap_err();
            assert!(
                error.message.contains("not one this server issued"),
                "{bad}"
            );
        }
        let error = Cursor::decode(&format!("c1.{}", "00".repeat(3000))).unwrap_err();
        assert!(error.message.contains("not one this server issued"));
    }

    #[test]
    fn pages_cover_the_listing_once_in_href_order_with_an_explicit_end() {
        let hrefs: Vec<String> = (0..250)
            .map(|i| format!("{BOOK}{:03x}.vcf", (i * 7919) % 4096))
            .collect();
        let refs: Vec<&str> = hrefs.iter().map(String::as_str).collect();
        let listing = listing_of(&refs, "\"1\"");
        let mut seen = Vec::new();
        let mut cursor: Option<Cursor> = None;
        let mut pages = 0;
        loop {
            let page = page(&listing, BOOK, cursor.as_ref(), 100).unwrap();
            pages += 1;
            assert_eq!(page.total, 250);
            assert!(!page.changed_since_cursor);
            assert!(page.refs.len() <= 100);
            seen.extend(page.refs.iter().map(|r| r.href.clone()));
            match page.next {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(pages, 3);
        assert_eq!(seen.len(), 250);
        let unique: BTreeSet<&String> = seen.iter().collect();
        assert_eq!(unique.len(), 250, "no duplicates");
        let mut expected = hrefs.clone();
        expected.sort();
        assert_eq!(seen, expected, "href order, every member once");
    }

    #[test]
    fn a_short_listing_is_one_complete_page_and_limits_are_clamped() {
        let listing = listing_of(&[&format!("{BOOK}b.vcf"), &format!("{BOOK}a.vcf")], "\"1\"");
        let page = page(&listing, BOOK, None, 500).unwrap();
        assert_eq!(page.refs.len(), 2);
        assert!(page.next.is_none());
        assert_eq!(page.refs[0].href, format!("{BOOK}a.vcf"));
        let one = super::page(&listing, BOOK, None, 0).unwrap();
        assert_eq!(one.refs.len(), 1, "limit 0 is clamped to 1");
        assert!(one.next.is_some());
        let none = listing_of(&[], "\"1\"");
        let empty = super::page(&none, BOOK, None, 25).unwrap();
        assert!(empty.refs.is_empty() && empty.next.is_none() && empty.total == 0);
    }

    #[test]
    fn a_cursor_from_another_book_is_refused_and_a_changed_book_is_reported() {
        let listing = listing_of(&[&format!("{BOOK}a.vcf"), &format!("{BOOK}b.vcf")], "\"2\"");
        let foreign = Cursor {
            book: OTHER_BOOK.trim_end_matches('/').to_owned(),
            after: format!("{OTHER_BOOK}a.vcf"),
            ctag: Some("\"2\"".to_owned()),
        };
        let error = page(&listing, BOOK, Some(&foreign), 10).unwrap_err();
        assert!(
            error.message.contains("another address book"),
            "{}",
            error.message
        );
        let stale = Cursor {
            book: BOOK.to_owned(),
            after: format!("{BOOK}a.vcf"),
            ctag: Some("\"1\"".to_owned()),
        };
        let page = page(&listing, BOOK, Some(&stale), 10).unwrap();
        assert!(page.changed_since_cursor);
        assert_eq!(page.refs.len(), 1);
        assert_eq!(page.refs[0].href, format!("{BOOK}b.vcf"));
    }

    #[test]
    fn the_change_flag_sticks_for_the_rest_of_the_enumeration() {
        // Three pages of one; the book changes between pages 1 and 2 and is
        // then quiet. A caller deciding on the last page must still see it.
        let hrefs: Vec<String> = ["a", "b", "c"]
            .iter()
            .map(|n| format!("{BOOK}{n}.vcf"))
            .collect();
        let refs: Vec<&str> = hrefs.iter().map(String::as_str).collect();
        let first = page(&listing_of(&refs, "\"1\""), BOOK, None, 1).unwrap();
        assert!(!first.changed_since_cursor);
        let c1 = first.next.unwrap();
        assert_eq!(c1.ctag.as_deref(), Some("\"1\""));
        let second = page(&listing_of(&refs, "\"2\""), BOOK, Some(&c1), 1).unwrap();
        assert!(second.changed_since_cursor);
        let c2 = second.next.unwrap();
        assert_eq!(
            c2.ctag.as_deref(),
            Some("\"1\""),
            "the origin ctag travels on"
        );
        let third = page(&listing_of(&refs, "\"2\""), BOOK, Some(&c2), 1).unwrap();
        assert!(
            third.changed_since_cursor,
            "still reported on the last page"
        );
        assert!(third.next.is_none());
    }

    fn card(n: usize) -> String {
        format!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:fixture-page-{n:03}\r\nFN:Fixture Page {n:03}\r\nN:Page;Fixture {n:03};;;\r\nEMAIL;TYPE=INTERNET:page{n:03}@example.test\r\nEND:VCARD\r\n"
        )
    }

    fn seed(fake: &FakeStalwart, book: &str, numbers: impl Iterator<Item = usize>) {
        fake.with(|state| {
            for n in numbers {
                state.seed(&format!("{book}fixture-page-{n:03}.vcf"), &card(n));
            }
        });
    }

    #[tokio::test]
    async fn enumerating_a_fixture_book_of_250_through_the_client_is_complete_and_bounded() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..250);
        seed(&fake, OTHER_BOOK, 900..905);
        let client = fake.client();
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0;
        loop {
            let out = list_page(&client, TOKEN, BOOK, cursor.as_deref(), 100, None)
                .await
                .unwrap();
            pages += 1;
            assert_eq!(out.total, 250, "the other book is not counted");
            assert!(out.contacts.len() <= 100);
            assert!(out.contacts.iter().all(|c| c.href.starts_with(BOOK)));
            assert!(out.contacts.iter().all(|c| c.etag.is_some()));
            all.extend(out.contacts.into_iter().map(|c| c.href));
            match out.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(pages, 3);
        assert_eq!(all.len(), 250);
        assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), 250);
        assert!(!all.iter().any(|href| href.starts_with(OTHER_BOOK)));
    }

    #[tokio::test]
    async fn bodies_come_in_the_requested_version_and_a_vanished_member_is_skipped() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..3);
        let client = fake.client();
        let out = list_page(&client, TOKEN, BOOK, None, 10, Some(Version::V4))
            .await
            .unwrap();
        assert_eq!(out.contacts.len(), 3);
        for contact in &out.contacts {
            let card = VCard::parse(&contact.vcard).unwrap();
            assert_eq!(card.version, Version::V4);
        }
        // Delete one between listing and page fetch: the fake's multiget
        // answers 404 for it and the page is just shorter.
        let gone = format!("{BOOK}fixture-page-001.vcf");
        let fake2 = FakeStalwart::start(Version::V3, true).await;
        seed(&fake2, BOOK, 0..3);
        fake2.with(|state| state.drops = vec![]);
        // Emulate the race by removing it from the store but leaving the
        // listing the client already took: fetch the listing, then delete.
        let client2 = fake2.client();
        let listing = client2.list_contact_refs(TOKEN, BOOK).await.unwrap();
        assert_eq!(listing.members.len(), 3);
        fake2.with(|state| {
            state.cards.remove(&gone);
        });
        let page = page(&listing, BOOK, None, 10).unwrap();
        let hrefs: Vec<String> = page.refs.iter().map(|r| r.href.clone()).collect();
        let bodies = client2
            .multiget_contacts(TOKEN, BOOK, &hrefs, None)
            .await
            .unwrap();
        assert_eq!(bodies.len(), 2);
        assert!(!bodies.iter().any(|c| c.href == gone));
    }

    #[tokio::test]
    async fn edits_during_an_enumeration_never_duplicate_and_are_reported() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..150);
        let client = fake.client();
        let first = list_page(&client, TOKEN, BOOK, None, 100, None)
            .await
            .unwrap();
        assert_eq!(first.contacts.len(), 100);
        assert!(!first.changed_since_cursor);
        let cursor = first.next_cursor.clone().unwrap();
        // Concurrent edits: one card deleted from the remainder, one added
        // that sorts after the cursor, one added that sorts before it.
        fake.with(|state| {
            state.cards.remove(&format!("{BOOK}fixture-page-120.vcf"));
            state.ctag += 1;
            state.seed(&format!("{BOOK}fixture-page-900.vcf"), &card(900));
            state.seed(&format!("{BOOK}fixture-page-000a.vcf"), &card(1));
        });
        let second = list_page(&client, TOKEN, BOOK, Some(&cursor), 100, None)
            .await
            .unwrap();
        assert!(second.changed_since_cursor, "the ctag moved");
        assert!(second.next_cursor.is_none());
        let hrefs: BTreeSet<String> = second.contacts.iter().map(|c| c.href.clone()).collect();
        let first_hrefs: BTreeSet<String> = first.contacts.iter().map(|c| c.href.clone()).collect();
        assert!(
            hrefs.is_disjoint(&first_hrefs),
            "no duplicates across pages"
        );
        assert!(
            hrefs.contains(&format!("{BOOK}fixture-page-900.vcf")),
            "added after the cursor"
        );
        assert!(
            !hrefs.contains(&format!("{BOOK}fixture-page-120.vcf")),
            "deleted"
        );
        assert!(
            !hrefs.contains(&format!("{BOOK}fixture-page-000a.vcf")),
            "added before the cursor is not revisited; changed_since_cursor says so"
        );
        assert_eq!(hrefs.len(), 150 - 100 - 1 + 1);
    }

    #[tokio::test]
    async fn a_member_the_server_lists_outside_the_book_is_dropped() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..3);
        seed(&fake, OTHER_BOOK, 0..1);
        let client = fake.client();
        // `default2` shares the prefix of `default` and is still another
        // book; a second response naming the collection must not reset its
        // ctag either.
        seed(&fake, "/dav/card/u/default2/", 0..1);
        for leak in [
            format!("{OTHER_BOOK}fixture-page-000.vcf"),
            "/dav/card/u/default2/fixture-page-000.vcf".to_owned(),
            "https://evil.example/dav/card/u/default/x.vcf".to_owned(),
            "/dav/card/u/default".to_owned(),
        ] {
            fake.with(|state| state.leak_href = Some(leak.clone()));
            let listing = client.list_contact_refs(TOKEN, BOOK).await.unwrap();
            assert_eq!(listing.members.len(), 3, "leak {leak} was dropped");
            assert!(listing.members.iter().all(|m| m.href.starts_with(BOOK)));
            assert!(listing.ctag.is_some(), "ctag kept despite {leak}");
            let out = list_page(&client, TOKEN, BOOK, None, 10, None)
                .await
                .unwrap();
            assert_eq!(out.total, 3);
            assert!(out.contacts.iter().all(|c| c.href.starts_with(BOOK)));
        }
    }

    #[tokio::test]
    async fn a_cursor_from_another_book_is_refused_before_any_fetch() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..5);
        seed(&fake, OTHER_BOOK, 0..5);
        let client = fake.client();
        let first = list_page(&client, TOKEN, OTHER_BOOK, None, 2, None)
            .await
            .unwrap();
        let cursor = first.next_cursor.unwrap();
        let requests_before = fake.server.received_requests().await.unwrap().len();
        let error = list_page(&client, TOKEN, BOOK, Some(&cursor), 2, None)
            .await
            .unwrap_err();
        assert!(
            error.message.contains("another address book"),
            "{}",
            error.message
        );
        assert_eq!(
            fake.server.received_requests().await.unwrap().len(),
            requests_before,
            "refused before any request reached the server"
        );
        // The same book spelled as an absolute URL is the same book.
        let absolute = format!("{}{OTHER_BOOK}", fake.server.uri());
        let second = list_page(&client, TOKEN, &absolute, Some(&cursor), 2, None)
            .await
            .unwrap();
        assert_eq!(second.contacts.len(), 2);
        let error = list_page(&client, TOKEN, BOOK, Some("c1.not-hex"), 2, None)
            .await
            .unwrap_err();
        assert!(error.message.contains("not one this server issued"));
    }

    #[tokio::test]
    async fn a_book_href_spelled_with_a_decoded_at_sign_is_the_same_book() {
        // Stalwart decodes the account segment on input and re-encodes it as
        // `%40` on output. A caller who types `@` must get the book, the
        // same cursor and the same cards, not an empty "complete" answer.
        let fake = FakeStalwart::start(Version::V3, true).await;
        fake.with(|state| state.canonical_encoding = true);
        let typed = "/dav/card/u@x.test/default/";
        let encoded = "/dav/card/u%40x.test/default/";
        seed(&fake, typed, 0..3);
        let client = fake.client();
        let from_typed = list_page(&client, TOKEN, typed, None, 10, None)
            .await
            .unwrap();
        assert_eq!(from_typed.total, 3);
        assert_eq!(from_typed.contacts.len(), 3, "{from_typed:?}");
        assert_eq!(from_typed.missing, 0);
        assert!(
            from_typed
                .contacts
                .iter()
                .all(|c| c.href.starts_with(encoded))
        );
        let from_encoded = list_page(&client, TOKEN, encoded, None, 2, None)
            .await
            .unwrap();
        assert_eq!(from_encoded.contacts.len(), 2);
        let cursor = from_encoded.next_cursor.unwrap();
        let rest = list_page(&client, TOKEN, typed, Some(&cursor), 2, None)
            .await
            .unwrap();
        assert_eq!(
            rest.contacts.len(),
            1,
            "a cursor is good for either spelling"
        );
        assert!(rest.next_cursor.is_none());
        let card = fetch(
            &client,
            TOKEN,
            &format!("{typed}fixture-page-001.vcf"),
            None,
        )
        .await
        .unwrap();
        assert!(card.vcard.contains("FN:Fixture Page 001"));
    }

    #[tokio::test]
    async fn bodies_are_matched_to_the_page_by_decoded_path_not_by_spelling() {
        // The listing says `%40`, the multiget answers `@`: still the same
        // three cards, none missing.
        let fake = FakeStalwart::start(Version::V3, true).await;
        fake.with(|state| {
            state.canonical_encoding = true;
            state.multiget_decoded_hrefs = true;
        });
        let book = "/dav/card/u@x.test/default/";
        seed(&fake, book, 0..3);
        let client = fake.client();
        let out = list_page(&client, TOKEN, book, None, 10, None)
            .await
            .unwrap();
        assert_eq!(out.contacts.len(), 3, "{out:?}");
        assert_eq!(out.missing, 0);
    }

    #[tokio::test]
    async fn a_listing_whose_members_all_lie_outside_the_book_is_refused_not_empty() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, OTHER_BOOK, 0..1);
        fake.with(|state| state.leak_href = Some(format!("{OTHER_BOOK}fixture-page-000.vcf")));
        let client = fake.client();
        let error = list_page(&client, TOKEN, BOOK, None, 10, None)
            .await
            .unwrap_err();
        assert!(error.message.contains("outside"), "{}", error.message);
        // A genuinely empty book is still an empty, complete page.
        fake.with(|state| state.leak_href = None);
        let empty = list_page(&client, TOKEN, BOOK, None, 10, None)
            .await
            .unwrap();
        assert_eq!(empty.total, 0);
        assert!(empty.next_cursor.is_none());
    }

    #[tokio::test]
    async fn a_member_that_vanishes_between_listing_and_fetch_is_counted_missing() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..5);
        let gone = format!("{BOOK}fixture-page-002.vcf");
        fake.with(|state| state.vanish_after_propfind = Some(gone.clone()));
        let client = fake.client();
        let out = list_page(&client, TOKEN, BOOK, None, 10, None)
            .await
            .unwrap();
        assert_eq!(out.total, 5);
        assert_eq!(out.contacts.len(), 4);
        assert_eq!(out.missing, 1);
        assert!(!out.contacts.iter().any(|c| c.href == gone));
    }

    #[tokio::test]
    async fn a_forbidden_resource_is_refused_without_ending_the_session() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..1);
        fake.with(|state| state.forbidden_prefix = Some("/dav/card/someone-else/".to_owned()));
        let client = fake.client();
        let error = fetch(&client, TOKEN, "/dav/card/someone-else/default/x.vcf", None)
            .await
            .unwrap_err();
        assert!(
            error.message.contains("refused access"),
            "{}",
            error.message
        );
        assert_ne!(error.code.0, crate::audit::AUTH_EXPIRED_CODE);
        let error = list_page(
            &client,
            TOKEN,
            "/dav/card/someone-else/default/",
            None,
            5,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            error.message.contains("refused access"),
            "{}",
            error.message
        );
        assert_ne!(error.code.0, crate::audit::AUTH_EXPIRED_CODE);
        // The book that is ours still answers with the same client.
        assert_eq!(
            list_page(&client, TOKEN, BOOK, None, 5, None)
                .await
                .unwrap()
                .total,
            1
        );
    }

    #[tokio::test]
    async fn a_same_origin_resource_that_is_not_a_vcard_is_refused() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/dav/cal/u/default/event.ics"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"1\"")
                    .set_body_raw(
                        "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
                        "text/calendar; charset=utf-8",
                    ),
            )
            .mount(&server)
            .await;
        let client = CardDavClient::new(&server.uri(), None, 1 << 20).unwrap();
        let error = fetch(&client, TOKEN, "/dav/cal/u/default/event.ics", None)
            .await
            .unwrap_err();
        assert!(error.message.contains("not a vCard"), "{}", error.message);
        assert!(error.message.contains("text/calendar"), "{}", error.message);
    }

    #[tokio::test]
    async fn fetch_returns_the_requested_rendering_with_its_etag_and_refuses_foreign_hrefs() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 7..8);
        let client = fake.client();
        let href = format!("{BOOK}fixture-page-007.vcf");
        let three = fetch(&client, TOKEN, &href, None).await.unwrap();
        assert!(three.vcard.starts_with("BEGIN:VCARD\r\nVERSION:3.0\r\n"));
        assert!(three.etag.is_some());
        let four = fetch(&client, TOKEN, &href, Some(Version::V4))
            .await
            .unwrap();
        assert!(four.vcard.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));
        assert_eq!(
            four.etag, three.etag,
            "the ETag names the card, not its rendering"
        );
        let error = fetch(
            &client,
            TOKEN,
            "https://evil.example/dav/card/u/default/x.vcf",
            None,
        )
        .await
        .unwrap_err();
        assert!(error.message.contains("href"), "{}", error.message);
        let error = fetch(&client, TOKEN, &format!("{BOOK}missing.vcf"), None)
            .await
            .unwrap_err();
        assert!(
            error.message.to_ascii_lowercase().contains("not found"),
            "{}",
            error.message
        );
    }

    #[tokio::test]
    async fn a_home_is_refused_not_listed_as_an_empty_book() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..3);
        fake.with(|state| {
            state.add_book(
                BOOK,
                "Contacts",
                "/dav/pal/u/",
                crate::fake_stalwart::OWNER_PRIVILEGES,
                false,
            );
        });
        let error = list_page(&fake.client(), TOKEN, "/dav/card/u/", None, 10, None)
            .await
            .unwrap_err();
        assert!(
            error.message.contains("not an address book"),
            "{}",
            error.message
        );
    }
}
