//! Read every card's birthday fields from one address book, in bounded
//! requests.
//!
//! `upcoming_birthdays` has to look at every card, and whole cards with photos
//! exceed the response cap. So the scan lists the book first (hrefs and
//! `ETag`s only), then fetches the members `SCAN_PAGE` at a time with a
//! partial `address-data` naming only [`BIRTHDAY_PROPERTIES`]
//! (RFC 6352 §10.4.2).
//!
//! **There is no fallback to whole cards.** A server that ignores the `prop`
//! list sends whole cards a page at a time; a page that then exceeds the cap
//! fails the call with the cap's error rather than retrying a larger or
//! unrestricted request. A listing the server truncated is refused as it is
//! for `list_contacts`, since a birthday list over part of a book reads as
//! complete.

use chrono::NaiveDate;

use crate::birthday::{self, Birthday};
use crate::carddav_client::{CardDavClient, CardDavError};
use crate::vcard::{VCard, Version, syntax, typed};

/// The properties a birthday answer is built from: the date, the names it
/// is reported under, and the card's identity. `VERSION` is named so the
/// partial card parses; Stalwart writes it only when the stored card has
/// one, so [`ensure_version`] supplies it otherwise.
pub const BIRTHDAY_PROPERTIES: &[&str] = &["VERSION", "UID", "FN", "N", "BDAY"];

/// Members fetched per `addressbook-multiget`. Small enough that a page of
/// partial cards is a few tens of kilobytes, and that a server ignoring the
/// `prop` list still has to send unusually large cards to cross the cap.
pub const SCAN_PAGE: usize = 50;

/// The version the partial cards are requested in. Either would do: the
/// date parser reads both forms, and Apple's `X-APPLE-OMIT-YEAR` parameter
/// travels as a parameter of `BDAY` in both.
pub const SCAN_VERSION: Version = Version::V3;

/// A card whose birthday falls inside the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The address book as it was asked for.
    pub book_href: String,
    pub href: String,
    pub uid: Option<String>,
    pub full_name: Option<String>,
    pub birthday: Birthday,
    pub days_until: u32,
}

/// What a scan saw, accumulated over every book scanned.
#[derive(Debug, Default)]
pub struct Scan {
    pub found: Vec<Found>,
    /// Cards read, with or without a `BDAY`.
    pub scanned: usize,
    /// Cards with a `BDAY` that is not a date.
    pub unparseable_birthdays: usize,
    /// Cards the server returned that do not parse as a vCard.
    pub unparseable_cards: usize,
    /// Books the server refused although it had listed them.
    pub unreadable_books: usize,
}

/// Scan every book in `book_hrefs`, accumulating one [`Scan`]. A book that is
/// refused is counted and does not fail the others.
pub async fn scan_books(
    client: &CardDavClient,
    token: &str,
    book_hrefs: &[String],
    today: NaiveDate,
    days: u32,
) -> Result<Scan, CardDavError> {
    let mut scan = Scan::default();
    for href in book_hrefs {
        match scan_book(client, token, href, today, days, &mut scan).await {
            Err(error) if error.is_unreadable_book() => scan.unreadable_books += 1,
            result => result?,
        }
    }
    Ok(scan)
}

/// Scan one book into `scan`: list it, then read its members' birthday
/// fields a page at a time.
pub async fn scan_book(
    client: &CardDavClient,
    token: &str,
    book_href: &str,
    today: NaiveDate,
    days: u32,
    scan: &mut Scan,
) -> Result<(), CardDavError> {
    each_card(
        client,
        token,
        book_href,
        BIRTHDAY_PROPERTIES,
        |href, card| {
            scan.scanned += 1;
            let Some(card) = card else {
                scan.unparseable_cards += 1;
                return;
            };
            let Some(property) = card.find("BDAY") else {
                return;
            };
            let Some(bday) = birthday::parse_property(property) else {
                scan.unparseable_birthdays += 1;
                return;
            };
            // The window decision lives in `birthday::within_window` and is
            // made nowhere else.
            let Some(days_until) = birthday::within_window(&bday, today, days) else {
                return;
            };
            scan.found.push(Found {
                book_href: book_href.to_owned(),
                href,
                uid: card.text("UID"),
                full_name: display_name(&card),
                birthday: bday,
                days_until,
            });
        },
    )
    .await
}

/// Hand every card of one book to `see`, with only `properties` and a page at
/// a time. `None` is a card that does not parse.
pub async fn each_card(
    client: &CardDavClient,
    token: &str,
    book_href: &str,
    properties: &[&str],
    mut see: impl FnMut(String, Option<VCard>) + Send,
) -> Result<(), CardDavError> {
    let listing = client.list_contact_refs(token, book_href).await?;
    let mut hrefs: Vec<String> = listing.members.into_iter().map(|r| r.href).collect();
    hrefs.sort();
    hrefs.dedup();
    for page in hrefs.chunks(SCAN_PAGE) {
        let contacts = client
            .multiget_contact_properties(token, book_href, page, properties, SCAN_VERSION)
            .await?;
        for contact in contacts {
            let card = VCard::parse(&ensure_version(&contact.vcard)).ok();
            see(contact.href, card);
        }
    }
    Ok(())
}

/// `FN`, or the given and family names from `N` when `FN` is absent or
/// empty: a card without `FN` is invalid but exists, and its birthday is
/// still a birthday.
pub fn display_name(card: &VCard) -> Option<String> {
    let view = typed::view(card);
    view.full_name
        .filter(|name| !name.trim().is_empty())
        .or_else(|| {
            let joined = [view.given_name, view.family_name]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ");
            (!joined.is_empty()).then_some(joined)
        })
}

/// The partial card with a `VERSION` line, inserted after `BEGIN:VCARD` when
/// the server wrote none. The value is the version the request asked for,
/// which is the version the server rendered in. Lines are read unfolded, as
/// `VCard::parse` reads them, so a folded value that happens to continue
/// with `VERSION:` is not mistaken for the property.
pub fn ensure_version(vcard: &str) -> String {
    let lines = syntax::unfold(vcard);
    let is_version = |line: &String| {
        line.split([':', ';'])
            .next()
            .is_some_and(|name| name.trim().eq_ignore_ascii_case("VERSION"))
    };
    if lines.iter().any(is_version) {
        return vcard.to_owned();
    }
    let mut out = String::with_capacity(vcard.len() + 16);
    let mut inserted = false;
    for line in &lines {
        out.push_str(line);
        out.push_str("\r\n");
        if !inserted && line.trim().eq_ignore_ascii_case("BEGIN:VCARD") {
            out.push_str("VERSION:");
            out.push_str(SCAN_VERSION.as_str());
            out.push_str("\r\n");
            inserted = true;
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_DAV_MAX_RESPONSE_BYTES;
    use crate::fake_stalwart::FakeStalwart;
    use std::fmt::Write as _;

    const TOKEN: &str = "token";
    const BOOK: &str = "/dav/card/u/default/";

    fn day(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).unwrap()
    }

    /// A client with the cap the deployment runs with, not a test-sized one.
    fn deployed_client(fake: &FakeStalwart) -> CardDavClient {
        CardDavClient::new(&fake.server.uri(), None, DEFAULT_DAV_MAX_RESPONSE_BYTES).unwrap()
    }

    /// A base64 `PHOTO` of `bytes` characters on one line; the fake folds it
    /// when it renders.
    fn photo(bytes: usize) -> String {
        let mut line = String::from("PHOTO;ENCODING=b;TYPE=JPEG:");
        line.push_str(&"QUJD".repeat(bytes / 4));
        line
    }

    fn card(uid: &str, name: &str, bday: Option<&str>, photo_bytes: usize) -> String {
        let mut text = format!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{uid}\r\nFN:{name}\r\nN:{name};;;;\r\nEMAIL:{uid}@example.net\r\n"
        );
        if let Some(bday) = bday {
            let _ = write!(text, "BDAY:{bday}\r\n");
        }
        if photo_bytes > 0 {
            let _ = write!(text, "{}\r\n", photo(photo_bytes));
        }
        text.push_str("END:VCARD\r\n");
        text
    }

    async fn book_of_photos(count: usize, photo_bytes: usize) -> FakeStalwart {
        let fake = FakeStalwart::start(Version::V3, true).await;
        fake.with(|state| {
            for i in 0..count {
                // Offsets 0..60 days from 2026-10-31, repeating every 60
                // cards, so a window of N days has a known number of matches.
                let date =
                    day(1980, 10, 31) + chrono::Duration::days(i64::try_from(i % 60).unwrap());
                state.seed(
                    &format!("{BOOK}c{i:04}.vcf"),
                    &card(
                        &format!("c{i:04}"),
                        &format!("Person {i:04}"),
                        Some(&date.format("%Y-%m-%d").to_string()),
                        photo_bytes,
                    ),
                );
            }
        });
        fake
    }

    /// A book whose photos put it over the default 8 MiB cap is still scanned.
    ///
    /// 60 cards with 200 KB photos is 12 MB in all and 10 MB per
    /// `SCAN_PAGE` of whole cards, so this fails both for a scan that asks
    /// for the whole book and for one that pages whole cards: only the
    /// partial `address-data` passes.
    #[tokio::test]
    async fn a_book_of_photos_over_the_response_cap_still_answers() {
        let fake = book_of_photos(60, 200_000).await;
        let client = deployed_client(&fake);

        let mut scan = Scan::default();
        scan_book(&client, TOKEN, BOOK, day(2026, 10, 31), 30, &mut scan)
            .await
            .unwrap();
        assert_eq!(scan.scanned, 60);
        // Offsets 0..=30 of 0..60: 31 cards.
        assert_eq!(scan.found.len(), 31);
        assert_eq!(scan.unparseable_birthdays, 0);
        assert_eq!(scan.unparseable_cards, 0);
        let today = scan.found.iter().find(|f| f.days_until == 0).unwrap();
        assert_eq!(today.full_name.as_deref(), Some("Person 0000"));
        assert_eq!(today.uid.as_deref(), Some("c0000"));
        assert_eq!(today.birthday.year, Some(1980));

        // Every card request named only the birthday fields; no request
        // asked for whole cards after the listing.
        let reports = fake.with(|state| state.reports.clone());
        let multigets: Vec<&String> = reports
            .iter()
            .filter(|body| body.contains("addressbook-multiget"))
            .collect();
        assert_eq!(multigets.len(), 2, "60 cards are two pages of {SCAN_PAGE}");
        for body in &multigets {
            for name in BIRTHDAY_PROPERTIES {
                assert!(body.contains(&format!(r#"<card:prop name="{name}"/>"#)));
            }
            assert!(!body.contains("PHOTO"));
        }
        assert!(
            reports
                .iter()
                .all(|body| !body.contains("addressbook-query"))
        );
    }

    /// The same book in pages of whole cards: one page alone is over the cap.
    #[tokio::test]
    async fn a_page_of_photos_over_the_response_cap_is_fetched_in_parts() {
        let fake = book_of_photos(60, 200_000).await;
        let page =
            crate::contact_page::list_page(&deployed_client(&fake), TOKEN, BOOK, None, 50, None)
                .await
                .unwrap();
        assert_eq!((page.contacts.len(), page.missing), (50, 0));
    }

    /// A server that ignores the `prop` list sends whole cards; the scan
    /// does not fall back to anything larger, and a page over the cap fails
    /// with the cap's error rather than a partial answer.
    #[tokio::test]
    async fn a_server_ignoring_the_prop_list_fails_on_the_cap_and_does_not_fall_back() {
        let fake = book_of_photos(60, 200_000).await;
        fake.with(|state| state.ignores_partial = true);
        let client = deployed_client(&fake);
        let mut scan = Scan::default();
        let result = scan_book(&client, TOKEN, BOOK, day(2026, 10, 31), 30, &mut scan).await;
        assert!(matches!(result, Err(CardDavError::TooLarge)), "{result:?}");
        let reports = fake.with(|state| state.reports.clone());
        assert_eq!(reports.len(), 1, "one page tried, nothing retried");
        assert!(
            reports
                .iter()
                .all(|body| !body.contains("addressbook-query"))
        );

        // Small cards from the same server answer correctly, whole or not.
        let fake = book_of_photos(3, 0).await;
        fake.with(|state| state.ignores_partial = true);
        let mut scan = Scan::default();
        scan_book(
            &deployed_client(&fake),
            TOKEN,
            BOOK,
            day(2026, 10, 31),
            1,
            &mut scan,
        )
        .await
        .unwrap();
        assert_eq!(scan.scanned, 3);
        assert_eq!(scan.found.len(), 2);
    }

    /// Missing, malformed and Apple-style birthdays, and a card that names
    /// itself only in `N`.
    #[tokio::test]
    async fn missing_and_malformed_birthdays_are_counted_not_fatal() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        fake.with(|state| {
            state.seed(&format!("{BOOK}a.vcf"), &card("a", "No Birthday", None, 0));
            state.seed(
                &format!("{BOOK}b.vcf"),
                &card("b", "Free Text", Some("circa 1984"), 0),
            );
            state.seed(
                &format!("{BOOK}c.vcf"),
                &card("c", "Month Thirteen", Some("--13-01"), 0),
            );
            state.seed(
                &format!("{BOOK}d.vcf"),
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:d\r\nFN:Apple Omit\r\nBDAY;X-APPLE-OMIT-YEAR=1604:1604-11-02\r\nEND:VCARD\r\n",
            );
            state.seed(
                &format!("{BOOK}e.vcf"),
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:e\r\nN:Tan;Mei Ling;;;\r\nBDAY:1990-11-01\r\nEND:VCARD\r\n",
            );
            state.seed(
                &format!("{BOOK}f.vcf"),
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:f\r\nFN:Text Value\r\nBDAY;VALUE=text:19961101\r\nEND:VCARD\r\n",
            );
        });
        let mut scan = Scan::default();
        scan_book(
            &deployed_client(&fake),
            TOKEN,
            BOOK,
            day(2026, 10, 31),
            7,
            &mut scan,
        )
        .await
        .unwrap();
        assert_eq!(scan.scanned, 6);
        assert_eq!(scan.unparseable_birthdays, 3);
        assert_eq!(scan.unparseable_cards, 0);
        let mut found: Vec<(Option<String>, u32, Option<i32>)> = scan
            .found
            .iter()
            .map(|f| (f.full_name.clone(), f.days_until, f.birthday.year))
            .collect();
        found.sort_by_key(|f| f.1);
        assert_eq!(
            found,
            vec![
                (Some("Mei Ling Tan".to_owned()), 1, Some(1990)),
                // The Apple marker reads as no year, not as 1604.
                (Some("Apple Omit".to_owned()), 2, None),
            ]
        );
    }

    /// Stalwart writes `VERSION` in a partial card only from the stored
    /// entry; a card without one still parses.
    #[tokio::test]
    async fn a_partial_card_without_version_still_parses() {
        let fake = book_of_photos(2, 0).await;
        fake.with(|state| state.partial_omits_version = true);
        let mut scan = Scan::default();
        scan_book(
            &deployed_client(&fake),
            TOKEN,
            BOOK,
            day(2026, 10, 31),
            0,
            &mut scan,
        )
        .await
        .unwrap();
        assert_eq!(scan.scanned, 2);
        assert_eq!(scan.unparseable_cards, 0);
        assert_eq!(scan.found.len(), 1);
        assert_eq!(
            ensure_version("BEGIN:VCARD\nFN:x\nEND:VCARD\n"),
            "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:x\r\nEND:VCARD\r\n"
        );
        // A folded value continuing with `VERSION:` is not a VERSION line.
        let folded = "BEGIN:VCARD\r\nFN:Long\r\n VERSION:not\r\nEND:VCARD\r\n";
        let fixed = ensure_version(folded);
        assert!(fixed.contains("\r\nVERSION:3.0\r\n"), "{fixed}");
        let card = VCard::parse(&fixed).unwrap();
        assert_eq!(card.text("FN").as_deref(), Some("LongVERSION:not"));
        // A card that has one is left as it is.
        let with = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:x\r\nEND:VCARD\r\n";
        assert_eq!(ensure_version(with), with);
    }

    /// Paging edges: an empty book makes no card request, a book of
    /// exactly one page makes one, one more card makes two, and every card
    /// is read exactly once.
    #[tokio::test]
    async fn pages_cover_every_card_once_at_the_page_boundaries() {
        for (count, pages) in [(0, 0), (1, 1), (SCAN_PAGE, 1), (SCAN_PAGE + 1, 2)] {
            let fake = book_of_photos(count, 0).await;
            let mut scan = Scan::default();
            scan_book(
                &deployed_client(&fake),
                TOKEN,
                BOOK,
                day(2026, 10, 31),
                366,
                &mut scan,
            )
            .await
            .unwrap();
            assert_eq!(scan.scanned, count, "{count} cards");
            assert_eq!(scan.found.len(), count, "{count} cards, 366-day window");
            let mut hrefs: Vec<&String> = scan.found.iter().map(|f| &f.href).collect();
            hrefs.dedup();
            assert_eq!(hrefs.len(), count);
            let multigets = fake.with(|state| {
                state
                    .reports
                    .iter()
                    .filter(|body| body.contains("addressbook-multiget"))
                    .count()
            });
            assert_eq!(multigets, pages, "{count} cards");
        }
    }

    /// A card deleted between the listing and its page is absent, not an
    /// error; a listing the server truncated is refused rather than read as
    /// the whole book.
    #[tokio::test]
    async fn a_vanished_card_is_skipped_and_a_truncated_listing_is_refused() {
        let fake = book_of_photos(3, 0).await;
        fake.with(|state| state.vanish_after_propfind = Some(format!("{BOOK}c0001.vcf")));
        let mut scan = Scan::default();
        scan_book(
            &deployed_client(&fake),
            TOKEN,
            BOOK,
            day(2026, 10, 31),
            366,
            &mut scan,
        )
        .await
        .unwrap();
        assert_eq!(scan.scanned, 2);

        let fake = book_of_photos(3, 0).await;
        fake.with(|state| state.max_results = Some(2));
        let mut scan = Scan::default();
        let result = scan_book(
            &deployed_client(&fake),
            TOKEN,
            BOOK,
            day(2026, 10, 31),
            366,
            &mut scan,
        )
        .await;
        assert!(
            matches!(result, Err(CardDavError::InvalidData(_))),
            "{result:?}"
        );
        assert_eq!(scan.scanned, 0);
    }

    /// The date edges through the scan rather than beside it: a window that
    /// crosses the new year, and 29 February in a common year.
    #[tokio::test]
    async fn the_window_crosses_the_year_and_a_leap_day_lands_on_the_first_of_march() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        fake.with(|state| {
            state.seed(
                &format!("{BOOK}y.vcf"),
                &card("y", "New Year", Some("--01-03"), 0),
            );
            state.seed(
                &format!("{BOOK}l.vcf"),
                &card("l", "Leap", Some("1996-02-29"), 0),
            );
            state.seed(
                &format!("{BOOK}p.vcf"),
                &card("p", "Past", Some("--12-27"), 0),
            );
        });
        let client = deployed_client(&fake);
        let mut scan = Scan::default();
        scan_book(&client, TOKEN, BOOK, day(2026, 12, 28), 6, &mut scan)
            .await
            .unwrap();
        assert_eq!(scan.found.len(), 1);
        assert_eq!(scan.found[0].days_until, 6);
        assert_eq!(scan.found[0].full_name.as_deref(), Some("New Year"));

        let mut scan = Scan::default();
        scan_book(&client, TOKEN, BOOK, day(2027, 2, 28), 1, &mut scan)
            .await
            .unwrap();
        assert_eq!(scan.found.len(), 1);
        assert_eq!(scan.found[0].full_name.as_deref(), Some("Leap"));
        assert_eq!(scan.found[0].days_until, 1);
    }

    /// Every book adds to one count: `contacts_scanned` is the sum over the
    /// books scanned, not the last book's size.
    #[tokio::test]
    async fn every_book_scanned_adds_to_one_count() {
        let fake = book_of_photos(3, 0).await;
        fake.with(|state| {
            state.seed(
                "/dav/card/u/other/x.vcf",
                &card("x", "Other Book", Some("1990-11-01"), 0),
            );
            state.seed("/dav/card/u/other/y.vcf", &card("y", "No Date", None, 0));
        });
        let books = [BOOK.to_owned(), "/dav/card/u/other/".to_owned()];
        let scan = scan_books(&deployed_client(&fake), TOKEN, &books, day(2026, 10, 31), 1)
            .await
            .unwrap();
        assert_eq!(scan.scanned, 5);
        let mut names: Vec<String> = scan.found.into_iter().filter_map(|f| f.full_name).collect();
        names.sort();
        assert_eq!(names, ["Other Book", "Person 0000", "Person 0001"]);
    }

    /// A card the server holds that does not parse is counted and skipped;
    /// the rest of the page still answers.
    #[tokio::test]
    async fn a_card_that_does_not_parse_is_counted_not_fatal() {
        let fake = book_of_photos(2, 0).await;
        fake.with(|state| {
            state
                .raw_multiget
                .insert(format!("{BOOK}c0000.vcf"), "not a vCard at all".to_owned());
        });
        let mut scan = Scan::default();
        scan_book(
            &deployed_client(&fake),
            TOKEN,
            BOOK,
            day(2026, 10, 31),
            1,
            &mut scan,
        )
        .await
        .unwrap();
        assert_eq!(scan.scanned, 2);
        assert_eq!(scan.unparseable_cards, 1);
        assert_eq!(scan.found.len(), 1);
        assert_eq!(scan.found[0].full_name.as_deref(), Some("Person 0001"));
    }

    /// A multiget that answers for a card it was not asked about (here, one
    /// in another book) does not count it or report its birthday.
    #[tokio::test]
    async fn a_card_the_page_did_not_name_is_not_reported() {
        let fake = book_of_photos(2, 0).await;
        fake.with(|state| {
            state.seed(
                "/dav/card/u/other/x.vcf",
                &card("x", "Stranger", Some("1990-10-31"), 0),
            );
            state.multiget_extra = Some("/dav/card/u/other/x.vcf".to_owned());
        });
        let mut scan = Scan::default();
        scan_book(
            &deployed_client(&fake),
            TOKEN,
            BOOK,
            day(2026, 10, 31),
            1,
            &mut scan,
        )
        .await
        .unwrap();
        assert_eq!(scan.scanned, 2);
        assert!(
            scan.found
                .iter()
                .all(|f| f.full_name.as_deref() != Some("Stranger"))
        );
        assert_eq!(scan.found.len(), 2);
    }

    /// A multiget that answers for one card twice reports it once.
    #[tokio::test]
    async fn a_card_answered_twice_is_counted_once() {
        let fake = book_of_photos(2, 0).await;
        fake.with(|state| state.multiget_extra = Some(format!("{BOOK}c0000.vcf")));
        let mut scan = Scan::default();
        scan_book(
            &deployed_client(&fake),
            TOKEN,
            BOOK,
            day(2026, 10, 31),
            1,
            &mut scan,
        )
        .await
        .unwrap();
        assert_eq!(scan.scanned, 2);
        assert_eq!(scan.found.len(), 2);
    }

    #[tokio::test]
    async fn a_home_is_refused_not_scanned_as_an_empty_book() {
        let fake = book_of_photos(2, 0).await;
        let mut scan = Scan::default();
        let result = scan_book(
            &deployed_client(&fake),
            TOKEN,
            "/dav/card/u/",
            day(2026, 10, 31),
            7,
            &mut scan,
        )
        .await;
        assert!(
            matches!(&result, Err(CardDavError::InvalidData(reason)) if reason.contains("not an address book")),
            "{result:?}"
        );
    }
}
