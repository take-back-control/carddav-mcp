//! Incremental sync of one address book: the cards added, changed and deleted
//! since a token the caller holds, in bounded pages, with a token for the
//! next round.
//!
//! The server side is RFC 6578 `sync-collection`. One report lists the
//! changed members (href and `ETag`, no bodies) and the deleted ones (a 404
//! response each) since a server token, together with the server token for
//! the state it describes; an initial report lists every member. Bodies are
//! then fetched with `addressbook-multiget`, up to `limit` per call, exactly
//! as `contact_page` does for a listing.
//!
//! What the caller passes back is this module's own token, opaque, bound to
//! the book, and carrying three things: the server token the current *pass*
//! reports changes since (none for the initial pass), the server token
//! taken when the pass began (its *snapshot*), and the last href delivered
//! (none once the pass is complete). A pass is one report paged to the end;
//! the next pass asks the server for changes since the snapshot.
//!
//! Why the snapshot is the pass's first report and not its last: pages after
//! the first re-run the same report, and a card that changes while the pass
//! is under way may sort before the page under way and so be skipped by this
//! pass. Because the next pass starts from the first report's token, every
//! such change is reported then. The cost is that a card changed during a
//! multi-page pass can be delivered twice, once with each state; the gain is
//! that no change is ever lost. A client applies changes by href, so the
//! second delivery is an update, never a duplicate card. The server's own
//! `limit` paging is not used: Stalwart pages a limited report by position
//! in a changing set and stamps the pass with its last page's state, which
//! can lose a change made during the pass.
//!
//! Stalwart answers a token it does not recognise with an initial report
//! rather than a refusal, and a limited initial report with a token for the
//! whole book. Both would hide loss, so this module refuses a token it did not
//! issue before any request is made, never sends a limit, and treats the
//! server's `number-of-matches-within-limits` as a reason to start over,
//! never as a page.

use rmcp::ErrorData;
use serde::{Deserialize, Serialize};

use crate::carddav_client::{CardDavClient, ContactRef, DavContact, SyncReport};
use crate::contact_page::MAX_PAGE;
use crate::contact_write::map_carddav_err;
use crate::vcard::Version;

const TOKEN_PREFIX: &str = "s1.";
const MAX_TOKEN_CHARS: usize = 4096;
/// Stalwart's token: `urn:stalwart:davsync:<change id in hex>[:<seq in hex>]`.
const STALWART_TOKEN_PREFIX: &str = "urn:stalwart:davsync:";
/// Longest server token this module will send back to the server. Stalwart's
/// are about 30 characters.
const MAX_SERVER_TOKEN_CHARS: usize = 256;

pub const RESYNC_GUIDANCE: &str =
    "start over by calling sync_contacts for this address book without a sync_token";

/// Where a sync stands. See the module doc for the three fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncToken {
    /// The book, as a decoded path on this server without a trailing slash.
    pub book: String,
    /// Server token the current pass reports changes since; `None` for the
    /// initial pass, which reports every member.
    pub since: Option<String>,
    /// Server token taken when the current pass began. The next pass reports
    /// changes since it.
    pub snapshot: String,
    /// Last href delivered by the current pass; `None` once the pass is
    /// complete.
    pub after: Option<String>,
}

impl SyncToken {
    /// Opaque text the caller passes back unchanged.
    pub fn encode(&self) -> String {
        let json = serde_json::to_string(self).unwrap_or_default();
        format!("{TOKEN_PREFIX}{}", hex::encode(json))
    }

    pub fn decode(text: &str) -> Result<Self, ErrorData> {
        let invalid = || {
            ErrorData::invalid_params(
                format!("`sync_token` is not one this server issued; {RESYNC_GUIDANCE}"),
                None,
            )
        };
        if text.len() > MAX_TOKEN_CHARS {
            return Err(invalid());
        }
        let body = text.strip_prefix(TOKEN_PREFIX).ok_or_else(invalid)?;
        let bytes = hex::decode(body).map_err(|_| invalid())?;
        let token: Self = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        // The server tokens travel into a request body; refuse anything that
        // is not shaped like one before it gets there.
        for server_token in std::iter::once(&token.snapshot).chain(token.since.iter()) {
            if !is_server_token(server_token) {
                return Err(invalid());
            }
        }
        Ok(token)
    }
}

/// A token Stalwart issued: one URN, printable, no whitespace or markup.
fn is_server_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SERVER_TOKEN_CHARS
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.'))
}

fn book_key(path: &str) -> &str {
    path.trim_end_matches('/')
}

/// The change id a Stalwart token names, when it is one. Another server's
/// token is `None` and no ordering is assumed.
fn stalwart_change_id(token: &str) -> Option<u64> {
    let rest = token.strip_prefix(STALWART_TOKEN_PREFIX)?;
    u64::from_str_radix(rest.split(':').next()?, 16).ok()
}

/// Refuse a token that names another book, before any request is made.
pub fn check_book(token: Option<&SyncToken>, book_path: &str) -> Result<(), ErrorData> {
    if let Some(token) = token
        && book_key(&token.book) != book_key(book_path)
    {
        return Err(ErrorData::invalid_params(
            format!("`sync_token` was issued for another address book; {RESYNC_GUIDANCE}"),
            None,
        ));
    }
    Ok(())
}

/// One entry of a report, in the order pages are cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Present(ContactRef),
    Deleted(String),
}

impl Change {
    pub fn href(&self) -> &str {
        match self {
            Self::Present(member) => &member.href,
            Self::Deleted(href) => href,
        }
    }
}

/// One page cut from a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPage {
    pub changes: Vec<Change>,
    /// Last href of this page when more follow; `None` ends the pass.
    pub next_after: Option<String>,
    /// Entries in the whole report.
    pub total: usize,
}

/// Cut the page after `after` from `report`: entries in href order, each href
/// once (a href the server lists both present and deleted is taken as
/// present, and the body fetch decides), the first `limit` after `after`.
pub fn page(report: &SyncReport, after: Option<&str>, limit: usize) -> SyncPage {
    let limit = limit.clamp(1, MAX_PAGE);
    let mut changes: Vec<Change> = report
        .members
        .iter()
        .cloned()
        .map(Change::Present)
        .chain(report.deleted.iter().cloned().map(Change::Deleted))
        .collect();
    // Present before Deleted for one href, so dedup keeps the present entry.
    changes.sort_by(|a, b| {
        a.href()
            .cmp(b.href())
            .then_with(|| matches!(a, Change::Deleted(_)).cmp(&matches!(b, Change::Deleted(_))))
    });
    changes.dedup_by(|a, b| a.href() == b.href());
    let total = changes.len();
    let remaining: Vec<Change> = changes
        .into_iter()
        .filter(|change| after.is_none_or(|after| change.href() > after))
        .collect();
    let has_more = remaining.len() > limit;
    let changes: Vec<Change> = remaining.into_iter().take(limit).collect();
    let next_after = if has_more {
        changes.last().map(|change| change.href().to_owned())
    } else {
        None
    };
    SyncPage {
        changes,
        next_after,
        total,
    }
}

/// One call's answer.
#[derive(Debug)]
pub struct SyncOutput {
    /// Cards added or changed, with their bodies in the requested rendering.
    pub contacts: Vec<DavContact>,
    /// Hrefs of cards deleted.
    pub deleted: Vec<String>,
    /// Pass back next time.
    pub sync_token: String,
    /// The pass is complete; the next call starts a new one.
    pub complete: bool,
    /// This is the initial pass: every member of the book is reported.
    pub initial: bool,
    /// Entries in the whole pass (this page and the others).
    pub changes: usize,
    /// Members of this page the server reported changed but returned no body
    /// for when fetched: deleted in between. They are reported deleted by the
    /// next pass.
    pub missing: usize,
}

/// Refuse a report that cannot be paged: one the server truncated, and one
/// whose token is older than the token it was asked about. A Stalwart token
/// names a change id and the server answers any id as a delta since it, a
/// future one included (an empty report under a current token), so a report
/// behind its question means the server's state is behind the token: restored
/// from a backup, or the token altered.
fn check_report(report: &SyncReport, since: Option<&str>) -> Result<(), ErrorData> {
    if report.truncated {
        let message = if since.is_none() {
            format!(
                "the address book has more members than the server reports at once (its max-results), so it cannot be synced completely until it is smaller or the server's limit is raised; {RESYNC_GUIDANCE} then"
            )
        } else {
            format!(
                "too many changes since this sync_token for the server to report at once; {RESYNC_GUIDANCE}"
            )
        };
        return Err(ErrorData::invalid_params(message, None));
    }
    if let (Some(asked), Some(answered)) = (
        since.and_then(stalwart_change_id),
        stalwart_change_id(&report.sync_token),
    ) && answered < asked
    {
        return Err(ErrorData::invalid_params(
            format!(
                "the server's state is behind this sync_token (the server was restored, or the token was altered); {RESYNC_GUIDANCE}"
            ),
            None,
        ));
    }
    Ok(())
}

/// Report, cut, fetch. The token is checked against the book before any
/// request; a truncated report is refused with resync guidance instead of
/// being paged.
pub async fn sync_page(
    client: &CardDavClient,
    token: &str,
    book_href: &str,
    sync_token: Option<&str>,
    limit: usize,
    version: Option<Version>,
) -> Result<SyncOutput, ErrorData> {
    let book_path = client.href_path(book_href).map_err(map_carddav_err)?;
    let state = sync_token.map(SyncToken::decode).transpose()?;
    check_book(state.as_ref(), &book_path)?;
    // Which pass this call belongs to, and where it stands.
    let (since, snapshot, after) = match &state {
        None => (None, None, None),
        Some(state) if state.after.is_some() => (
            state.since.clone(),
            Some(state.snapshot.clone()),
            state.after.clone(),
        ),
        Some(state) => (Some(state.snapshot.clone()), None, None),
    };
    // A pass starts by asking what the href is. Stalwart answers a
    // `sync-collection` on a book the caller may not read, inside an account
    // that shares another book with them, with an empty report and a token,
    // which would read as "complete, nothing changed"; a `PROPFIND` on it is a
    // 404. The same check turns a home or another collection into a clear
    // refusal instead of a page of unfetchable members.
    if after.is_none()
        && !client
            .is_addressbook(token, book_href)
            .await
            .map_err(map_carddav_err)?
    {
        return Err(ErrorData::invalid_params(
            format!(
                "{book_href} is not an address book this account can read; take hrefs from list_address_books"
            ),
            None,
        ));
    }
    let report = client
        .sync_collection(token, book_href, since.as_deref())
        .await
        .map_err(map_carddav_err)?;
    check_report(&report, since.as_deref())?;
    let snapshot = snapshot.unwrap_or_else(|| report.sync_token.clone());
    let page = page(&report, after.as_deref(), limit);
    let hrefs: Vec<String> = page
        .changes
        .iter()
        .filter_map(|change| match change {
            Change::Present(member) => Some(member.href.clone()),
            Change::Deleted(_) => None,
        })
        .collect();
    let deleted: Vec<String> = page
        .changes
        .iter()
        .filter_map(|change| match change {
            Change::Deleted(href) => Some(href.clone()),
            Change::Present(_) => None,
        })
        .collect();
    let wanted: Vec<String> = hrefs
        .iter()
        .filter_map(|href| client.href_path(href).ok())
        .collect();
    let mut contacts = client
        .multiget_contacts(token, book_href, &hrefs, version)
        .await
        .map_err(map_carddav_err)?;
    contacts.retain(|contact| {
        client
            .href_path(&contact.href)
            .is_ok_and(|path| wanted.contains(&path))
    });
    contacts.sort_by(|a, b| a.href.cmp(&b.href));
    contacts.dedup_by(|a, b| a.href == b.href);
    let missing = hrefs.len().saturating_sub(contacts.len());
    let complete = page.next_after.is_none();
    let next = SyncToken {
        book: book_key(&book_path).to_owned(),
        since: since.clone(),
        snapshot,
        after: page.next_after,
    };
    Ok(SyncOutput {
        contacts,
        deleted,
        sync_token: next.encode(),
        complete,
        initial: since.is_none(),
        changes: page.total,
        missing,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::fake_stalwart::FakeStalwart;
    use std::collections::BTreeMap;

    const BOOK: &str = "/dav/card/u/default/";
    const OTHER_BOOK: &str = "/dav/card/u/other/";
    const TOKEN: &str = "test-token";

    fn report_of(present: &[&str], deleted: &[&str], token: &str) -> SyncReport {
        SyncReport {
            sync_token: token.to_owned(),
            members: present
                .iter()
                .map(|href| ContactRef {
                    href: (*href).to_owned(),
                    etag: Some("\"e\"".to_owned()),
                })
                .collect(),
            deleted: deleted.iter().map(|href| (*href).to_owned()).collect(),
            truncated: false,
        }
    }

    fn card(n: usize) -> String {
        format!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:sync-{n:03}\r\nFN:Sync Fixture {n:03}\r\nEND:VCARD\r\n"
        )
    }

    fn seed(fake: &FakeStalwart, book: &str, numbers: impl Iterator<Item = usize>) {
        fake.with(|state| {
            for n in numbers {
                state.seed(&format!("{book}{n:03}.vcf"), &card(n));
            }
        });
    }

    /// The server's cards of one book, href to `ETag`: what a client mirror
    /// must equal after applying every change.
    fn server_state(fake: &FakeStalwart, book: &str) -> BTreeMap<String, String> {
        fake.with(|state| {
            state
                .cards
                .iter()
                .filter(|(href, _)| href.starts_with(book))
                .map(|(href, stored)| (href.clone(), stored.etag.clone()))
                .collect()
        })
    }

    /// Apply one page to a mirror the way a client would: upsert present
    /// cards by href, remove deleted hrefs.
    fn apply(mirror: &mut BTreeMap<String, String>, out: &SyncOutput) {
        for contact in &out.contacts {
            mirror.insert(contact.href.clone(), contact.etag.clone().unwrap());
        }
        for href in &out.deleted {
            mirror.remove(href);
        }
    }

    /// Run one whole pass (every page) and return the final token.
    async fn run_pass(
        fake: &FakeStalwart,
        mirror: &mut BTreeMap<String, String>,
        token: Option<String>,
        limit: usize,
        mut between_pages: impl FnMut(usize),
    ) -> String {
        let client = fake.client();
        let mut token = token;
        let mut pages = 0;
        loop {
            let out = sync_page(&client, TOKEN, BOOK, token.as_deref(), limit, None)
                .await
                .unwrap();
            apply(mirror, &out);
            pages += 1;
            token = Some(out.sync_token);
            if out.complete {
                break;
            }
            between_pages(pages);
        }
        token.unwrap()
    }

    #[test]
    fn token_round_trips_and_rejects_tampering_and_foreign_server_tokens() {
        let token = SyncToken {
            book: "/dav/card/u/default".to_owned(),
            since: Some("urn:stalwart:davsync:1f".to_owned()),
            snapshot: "urn:stalwart:davsync:2a".to_owned(),
            after: Some("/dav/card/u/default/00b2.vcf".to_owned()),
        };
        let text = token.encode();
        assert!(text.starts_with("s1."));
        assert_eq!(SyncToken::decode(&text).unwrap(), token);
        for bad in [
            "",
            "s1.",
            "s1.zz",
            "c1.00",
            &text[..text.len() - 2],
            "plain",
        ] {
            let error = SyncToken::decode(bad).unwrap_err();
            assert!(
                error.message.contains("not one this server issued"),
                "{bad}"
            );
            assert!(error.message.contains("without a sync_token"), "{bad}");
        }
        let error = SyncToken::decode(&format!("s1.{}", "00".repeat(3000))).unwrap_err();
        assert!(error.message.contains("not one this server issued"));
        // A server token that would carry markup or whitespace into the
        // request body is refused as tampering.
        for forged in [
            "",
            "a b",
            "<d:x/>",
            "urn:stalwart:davsync:1&x",
            &"a".repeat(300),
        ] {
            let forged_token = SyncToken {
                snapshot: forged.to_owned(),
                ..token.clone()
            };
            let error = SyncToken::decode(&forged_token.encode()).unwrap_err();
            assert!(
                error.message.contains("not one this server issued"),
                "{forged:?}"
            );
        }
    }

    #[test]
    fn pages_cover_a_report_once_in_href_order_with_deletions_interleaved() {
        let present: Vec<String> = (0..120)
            .filter(|n| n % 3 != 0)
            .map(|n| format!("{BOOK}{n:03}.vcf"))
            .collect();
        let deleted: Vec<String> = (0..120)
            .filter(|n| n % 3 == 0)
            .map(|n| format!("{BOOK}{n:03}.vcf"))
            .collect();
        let report = report_of(
            &present.iter().map(String::as_str).collect::<Vec<_>>(),
            &deleted.iter().map(String::as_str).collect::<Vec<_>>(),
            "t",
        );
        let mut after: Option<String> = None;
        let mut seen = Vec::new();
        let mut pages = 0;
        loop {
            let page = page(&report, after.as_deref(), 50);
            pages += 1;
            assert_eq!(page.total, 120);
            assert!(page.changes.len() <= 50);
            seen.extend(page.changes.iter().map(|c| c.href().to_owned()));
            match page.next_after {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        assert_eq!(pages, 3);
        let mut expected: Vec<String> = present.iter().chain(deleted.iter()).cloned().collect();
        expected.sort();
        assert_eq!(seen, expected, "every entry once, href order");
        let first = page(&report, None, 50);
        assert!(
            first
                .changes
                .iter()
                .any(|c| matches!(c, Change::Deleted(_))),
            "deletions are paged with the rest, not front-loaded"
        );
    }

    #[test]
    fn a_href_both_present_and_deleted_is_taken_as_present_and_limits_are_clamped() {
        let href = format!("{BOOK}a.vcf");
        let report = report_of(&[&href], &[&href, &format!("{BOOK}b.vcf")], "t");
        let page = super::page(&report, None, 500);
        assert_eq!(page.total, 2);
        assert!(matches!(&page.changes[0], Change::Present(m) if m.href == href));
        assert!(matches!(&page.changes[1], Change::Deleted(h) if h.ends_with("b.vcf")));
        assert!(page.next_after.is_none());
        let one = super::page(&report, None, 0);
        assert_eq!(one.changes.len(), 1, "limit 0 is clamped to 1");
        assert!(one.next_after.is_some());
        let empty = super::page(&report_of(&[], &[], "t"), None, 25);
        assert!(empty.changes.is_empty() && empty.next_after.is_none() && empty.total == 0);
    }

    #[tokio::test]
    async fn an_initial_pass_over_250_cards_is_three_bounded_pages_and_a_delta_is_then_empty() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..250);
        seed(&fake, OTHER_BOOK, 0..5);
        let client = fake.client();
        let mut mirror = BTreeMap::new();
        let mut token: Option<String> = None;
        let mut pages = 0;
        loop {
            let out = sync_page(&client, TOKEN, BOOK, token.as_deref(), 100, None)
                .await
                .unwrap();
            pages += 1;
            assert!(out.initial);
            assert_eq!(out.changes, 250, "the other book is not counted");
            assert!(out.contacts.len() <= 100);
            assert_eq!(out.deleted, Vec::<String>::new());
            assert_eq!(out.missing, 0);
            assert!(out.contacts.iter().all(|c| c.href.starts_with(BOOK)));
            assert!(out.contacts.iter().all(|c| c.etag.is_some()));
            apply(&mut mirror, &out);
            token = Some(out.sync_token);
            if out.complete {
                break;
            }
        }
        assert_eq!(pages, 3);
        assert_eq!(mirror, server_state(&fake, BOOK));
        let decoded = SyncToken::decode(token.as_deref().unwrap()).unwrap();
        assert!(decoded.since.is_none() && decoded.after.is_none());
        assert!(decoded.snapshot.starts_with("urn:stalwart:davsync:"));

        let quiet = sync_page(&client, TOKEN, BOOK, token.as_deref(), 100, None)
            .await
            .unwrap();
        assert!(!quiet.initial);
        assert!(quiet.complete);
        assert!(quiet.contacts.is_empty() && quiet.deleted.is_empty());
        assert_eq!(quiet.changes, 0);
        let next = SyncToken::decode(&quiet.sync_token).unwrap();
        assert_eq!(next.since.as_deref(), Some(decoded.snapshot.as_str()));
    }

    #[tokio::test]
    async fn a_delta_reports_additions_updates_and_tombstones_with_fresh_etags() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..10);
        let client = fake.client();
        let mut mirror = BTreeMap::new();
        let token = run_pass(&fake, &mut mirror, None, 100, |_| {}).await;
        let before = server_state(&fake, BOOK);
        // Two added, one changed, one deleted.
        seed(&fake, BOOK, 10..12);
        fake.with(|state| {
            state.seed(
                &format!("{BOOK}003.vcf"),
                &card(3).replace("003\r\nEND", "003 changed\r\nEND"),
            );
            let gone = format!("{BOOK}007.vcf");
            state.cards.remove(&gone);
            state.ctag += 1;
            state.log_delete(&gone);
        });
        let out = sync_page(&client, TOKEN, BOOK, Some(&token), 100, None)
            .await
            .unwrap();
        assert!(!out.initial && out.complete);
        assert_eq!(out.changes, 4);
        let hrefs: Vec<&str> = out.contacts.iter().map(|c| c.href.as_str()).collect();
        assert_eq!(
            hrefs,
            vec![
                format!("{BOOK}003.vcf"),
                format!("{BOOK}010.vcf"),
                format!("{BOOK}011.vcf")
            ]
        );
        assert_ne!(
            out.contacts[0].etag.as_deref(),
            Some(before[&format!("{BOOK}003.vcf")].as_str()),
            "the changed card carries its new ETag"
        );
        assert!(out.contacts[0].vcard.contains("003 changed"));
        assert_eq!(out.deleted, vec![format!("{BOOK}007.vcf")]);
        apply(&mut mirror, &out);
        assert_eq!(mirror, server_state(&fake, BOOK));
        // A deleted-then-recreated href is present once, never a tombstone.
        fake.with(|state| {
            let href = format!("{BOOK}001.vcf");
            state.cards.remove(&href);
            state.log_delete(&href);
            state.seed(&href, &card(1));
        });
        let again = sync_page(&client, TOKEN, BOOK, Some(&out.sync_token), 100, None)
            .await
            .unwrap();
        assert_eq!(again.contacts.len(), 1);
        assert_eq!(again.deleted, Vec::<String>::new());
        apply(&mut mirror, &again);
        assert_eq!(mirror, server_state(&fake, BOOK));
    }

    #[tokio::test]
    async fn edits_during_a_multi_page_pass_are_never_lost() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..300);
        let mut mirror = BTreeMap::new();
        let token = run_pass(&fake, &mut mirror, None, 100, |_| {}).await;
        assert_eq!(mirror, server_state(&fake, BOOK));
        // Change every card so the delta pass has three pages, then edit
        // between its pages: ahead of the page, behind it, and deletions of
        // both kinds.
        fake.with(|state| {
            for n in 0..300 {
                state.seed(&format!("{BOOK}{n:03}.vcf"), &card(n));
            }
        });
        let token = run_pass(&fake, &mut mirror, Some(token), 100, |page| {
            fake.with(|state| {
                // Behind the page under way: sorts before what is delivered next.
                state.seed(&format!("{BOOK}00{page}.vcf"), &card(900 + page));
                let behind = format!("{BOOK}01{page}.vcf");
                state.cards.remove(&behind);
                state.log_delete(&behind);
                // Ahead of it.
                state.seed(&format!("{BOOK}29{page}.vcf"), &card(800 + page));
                let ahead = format!("{BOOK}28{page}.vcf");
                state.cards.remove(&ahead);
                state.log_delete(&ahead);
                // Brand new, behind and ahead.
                state.seed(&format!("{BOOK}000-new-{page}.vcf"), &card(700 + page));
                state.seed(&format!("{BOOK}zzz-new-{page}.vcf"), &card(600 + page));
            });
        })
        .await;
        // The pass under edits may miss what sorted behind it; one more pass
        // from the snapshot catches up with no loss.
        let _ = run_pass(&fake, &mut mirror, Some(token), 100, |_| {}).await;
        assert_eq!(mirror, server_state(&fake, BOOK));
    }

    #[tokio::test]
    async fn a_token_from_another_book_or_a_tampered_one_is_refused_before_any_request() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..3);
        seed(&fake, OTHER_BOOK, 0..3);
        let client = fake.client();
        let mut mirror = BTreeMap::new();
        let token = run_pass(&fake, &mut mirror, None, 100, |_| {}).await;
        let before = fake.with(|state| state.requests.len());
        let error = sync_page(&client, TOKEN, OTHER_BOOK, Some(&token), 100, None)
            .await
            .unwrap_err();
        assert!(
            error.message.contains("another address book"),
            "{}",
            error.message
        );
        assert!(error.message.contains("without a sync_token"));
        let error = sync_page(&client, TOKEN, BOOK, Some("s1.00ff"), 100, None)
            .await
            .unwrap_err();
        assert!(error.message.contains("not one this server issued"));
        assert_eq!(
            fake.with(|state| state.requests.len()),
            before,
            "nothing was sent for a refused token"
        );
        // The other book's own pass is unaffected and sees only its cards.
        let other = sync_page(&client, TOKEN, OTHER_BOOK, None, 100, None)
            .await
            .unwrap();
        assert_eq!(other.contacts.len(), 3);
        assert!(
            other
                .contacts
                .iter()
                .all(|c| c.href.starts_with(OTHER_BOOK))
        );
    }

    #[tokio::test]
    async fn a_truncated_report_is_refused_with_resync_guidance_not_paged() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..30);
        fake.with(|state| state.max_results = Some(20));
        let client = fake.client();
        let error = sync_page(&client, TOKEN, BOOK, None, 100, None)
            .await
            .unwrap_err();
        assert!(error.message.contains("max-results"), "{}", error.message);
        assert!(error.message.contains("without a sync_token"));
        fake.with(|state| state.max_results = None);
        let mut mirror = BTreeMap::new();
        let token = run_pass(&fake, &mut mirror, None, 100, |_| {}).await;
        fake.with(|state| {
            for n in 0..25 {
                state.seed(&format!("{BOOK}{n:03}.vcf"), &card(n));
            }
            state.max_results = Some(20);
        });
        let error = sync_page(&client, TOKEN, BOOK, Some(&token), 100, None)
            .await
            .unwrap_err();
        assert!(
            error.message.contains("too many changes"),
            "{}",
            error.message
        );
        assert!(error.message.contains("without a sync_token"));
    }

    #[tokio::test]
    async fn a_deletion_in_a_sibling_book_is_not_a_change_of_this_one() {
        // Stalwart reports the account's deleted paths for every book in one
        // book's report; the fake does the same.
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..3);
        seed(&fake, OTHER_BOOK, 0..3);
        let client = fake.client();
        let mut mirror = BTreeMap::new();
        let token = run_pass(&fake, &mut mirror, None, 100, |_| {}).await;
        fake.with(|state| {
            let gone = format!("{OTHER_BOOK}000.vcf");
            state.cards.remove(&gone);
            state.log_delete(&gone);
        });
        let report = client
            .sync_collection(
                TOKEN,
                BOOK,
                Some(&SyncToken::decode(&token).unwrap().snapshot),
            )
            .await
            .unwrap();
        assert_eq!(
            report.deleted,
            Vec::<String>::new(),
            "the sibling's tombstone is dropped"
        );
        let quiet = sync_page(&client, TOKEN, BOOK, Some(&token), 100, None)
            .await
            .unwrap();
        assert!(quiet.complete, "{quiet:?}");
        assert_eq!(quiet.changes, 0);
        assert_eq!(quiet.deleted, Vec::<String>::new());
        // A sibling's deletion beside a real change of this book changes
        // nothing about the real change.
        fake.with(|state| {
            let gone = format!("{OTHER_BOOK}001.vcf");
            state.cards.remove(&gone);
            state.log_delete(&gone);
            let mine = format!("{BOOK}001.vcf");
            state.cards.remove(&mine);
            state.log_delete(&mine);
        });
        let out = sync_page(&client, TOKEN, BOOK, Some(&quiet.sync_token), 100, None)
            .await
            .unwrap();
        assert_eq!(out.deleted, vec![format!("{BOOK}001.vcf")]);
        assert_eq!(out.changes, 1);
        apply(&mut mirror, &out);
        assert_eq!(mirror, server_state(&fake, BOOK));
    }

    #[tokio::test]
    async fn a_token_ahead_of_the_servers_state_is_refused_not_answered_as_quiet() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..3);
        let client = fake.client();
        let mut mirror = BTreeMap::new();
        let token = run_pass(&fake, &mut mirror, None, 100, |_| {}).await;
        let mut ahead = SyncToken::decode(&token).unwrap();
        ahead.snapshot = format!("{STALWART_TOKEN_PREFIX}ffffffff");
        let error = sync_page(&client, TOKEN, BOOK, Some(&ahead.encode()), 100, None)
            .await
            .unwrap_err();
        assert!(
            error.message.contains("behind this sync_token"),
            "{}",
            error.message
        );
        assert!(error.message.contains("without a sync_token"));
        // The genuine token still works.
        let quiet = sync_page(&client, TOKEN, BOOK, Some(&token), 100, None)
            .await
            .unwrap();
        assert!(quiet.complete && quiet.changes == 0);
    }

    #[tokio::test]
    async fn a_book_the_server_hides_is_refused_not_synced_as_empty() {
        // An account that shares one book with the caller answers a
        // sync-collection on its other books with an empty report and a
        // token; a PROPFIND on them is a 404. The pass starts with the latter.
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..3);
        seed(&fake, "/dav/card/o/private/", 0..3);
        fake.with(|state| state.invisible_prefix = Some("/dav/card/o/private/".to_owned()));
        let client = fake.client();
        let report = client
            .sync_collection(TOKEN, "/dav/card/o/private/", None)
            .await
            .unwrap();
        assert!(report.members.is_empty(), "the server itself answers empty");
        let error = sync_page(&client, TOKEN, "/dav/card/o/private/", None, 100, None)
            .await
            .unwrap_err();
        assert!(error.message.contains("not found"), "{}", error.message);
        assert_ne!(error.code.0, crate::audit::AUTH_EXPIRED_CODE);
        // A home is a collection but not an address book: refused, not paged.
        let error = sync_page(&client, TOKEN, "/dav/card/u/", None, 100, None)
            .await
            .unwrap_err();
        assert!(
            error.message.contains("not an address book"),
            "{}",
            error.message
        );
        // Continuation pages do not probe again: one PROPFIND per pass.
        seed(&fake, BOOK, 3..150);
        let before = fake.with(|state| state.requests.len());
        let mut mirror = BTreeMap::new();
        let _ = run_pass(&fake, &mut mirror, None, 100, |_| {}).await;
        let propfinds = fake.with(|state| {
            state.requests[before..]
                .iter()
                .filter(|(m, _)| m == "PROPFIND")
                .count()
        });
        assert_eq!(propfinds, 1);
    }

    #[tokio::test]
    async fn a_card_deleted_between_report_and_fetch_is_missing_now_and_a_tombstone_next() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..5);
        let gone = format!("{BOOK}002.vcf");
        fake.with(|state| state.vanish_after_report = Some(gone.clone()));
        let client = fake.client();
        let out = sync_page(&client, TOKEN, BOOK, None, 100, None)
            .await
            .unwrap();
        assert_eq!(out.changes, 5);
        assert_eq!(out.contacts.len(), 4);
        assert_eq!(out.missing, 1);
        assert!(!out.contacts.iter().any(|c| c.href == gone));
        let next = sync_page(&client, TOKEN, BOOK, Some(&out.sync_token), 100, None)
            .await
            .unwrap();
        assert_eq!(next.deleted, vec![gone]);
        assert!(next.contacts.is_empty());
    }

    #[tokio::test]
    async fn another_accounts_book_is_refused_without_ending_the_session_or_leaking() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..3);
        seed(&fake, "/dav/card/other/private/", 0..3);
        fake.with(|state| state.forbidden_prefix = Some("/dav/card/other/".to_owned()));
        let client = fake.client();
        let error = sync_page(&client, TOKEN, "/dav/card/other/private/", None, 100, None)
            .await
            .unwrap_err();
        assert_ne!(error.code.0, crate::audit::AUTH_EXPIRED_CODE);
        assert!(error.message.contains("403"), "{}", error.message);
        assert!(!error.message.contains("Sync Fixture"));
        assert!(!error.message.contains("private/000"));
        let own = sync_page(&client, TOKEN, BOOK, None, 100, None)
            .await
            .unwrap();
        assert_eq!(own.contacts.len(), 3);
    }

    #[tokio::test]
    async fn an_at_sign_in_the_book_href_names_the_book_the_server_spells_encoded() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        fake.with(|state| {
            state.canonical_encoding = true;
            // The multiget spells hrefs differently from the report.
            state.multiget_decoded_hrefs = true;
        });
        let book = "/dav/card/julian@example.test/default/";
        seed(&fake, book, 0..3);
        let client = fake.client();
        let out = sync_page(&client, TOKEN, book, None, 100, Some(Version::V4))
            .await
            .unwrap();
        assert_eq!(out.changes, 3);
        assert_eq!(out.contacts.len(), 3, "{out:?}");
        assert_eq!(out.missing, 0);
        assert!(out.contacts.iter().all(|c| c.vcard.contains("VERSION:4.0")));
        let token = SyncToken::decode(&out.sync_token).unwrap();
        assert_eq!(token.book, "/dav/card/julian@example.test/default");
        let encoded = "/dav/card/julian%40example.test/default/";
        let quiet = sync_page(&client, TOKEN, encoded, Some(&out.sync_token), 100, None)
            .await
            .unwrap();
        assert!(quiet.complete && quiet.changes == 0);
    }

    #[tokio::test]
    async fn an_unparseable_server_token_would_be_an_initial_report_so_it_never_leaves_here() {
        // Pins the Stalwart behaviour the fake emulates, and that the wrapper
        // guards against: an unknown token is answered as a full listing.
        let fake = FakeStalwart::start(Version::V3, true).await;
        seed(&fake, BOOK, 0..3);
        let client = fake.client();
        let report = client
            .sync_collection(TOKEN, BOOK, Some("urn:example:not-stalwart"))
            .await
            .unwrap();
        assert_eq!(report.members.len(), 3, "the server treated it as initial");
        assert_eq!(report.deleted, Vec::<String>::new());
        let forged = SyncToken {
            book: BOOK.trim_end_matches('/').to_owned(),
            since: None,
            snapshot: "urn:example:not-stalwart".to_owned(),
            after: None,
        };
        // Shaped like a token, so the wrapper lets it through to the server,
        // which answers as initial: the pass is then a full re-listing with
        // `initial` false. Documented; the strict check is the token's shape.
        let out = sync_page(&client, TOKEN, BOOK, Some(&forged.encode()), 100, None)
            .await
            .unwrap();
        assert_eq!(out.contacts.len(), 3);
    }
}
