use crate::{
    Client, Invitation,
    transport::{HttpTransport, validate_endpoint},
    vault,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use spora_core::{new_id, now_ms, valid_id};
use std::{collections::BTreeSet, fs, path::Path};
use zeroize::Zeroizing;

const CONTACT: &[u8] = b"spora/android/contact/v1";
const PILOT_OFFER: &[u8] = b"spora/android/pilot-offer/v1";

use crate::model::Reservation;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Relay {
    endpoint: String,
    token: Option<String>,
    reservation: Option<Reservation>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Setup {
    format: String,
    conversation: String,
    ca_pem: String,
    relays: Vec<Relay>,
    invitation: Invitation,
}
#[derive(Serialize, Deserialize)]
struct Contact {
    peer: String,
    ca_pem: String,
    reply: Invitation,
    #[serde(default)]
    reply_to: Option<String>,
}

fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    let _ = dir;
    Ok(())
}

fn publish(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    let tmp = dir.join(format!("pending-{}", new_id()));
    vault::write_new(&tmp, data)?;
    fs::rename(tmp, dir.join(name))?;
    sync_dir(dir)
}

fn profile(root: &Path, key: &Zeroizing<[u8; 32]>) -> Result<Client> {
    let dir = root.join("profile");
    if !dir.try_exists()? {
        ensure!(
            !root.join("contact").try_exists()?
                && !root.join("pilot-ticket").try_exists()?
                && !root.join("pilot-offer").try_exists()?,
            "existing profile missing"
        );
        let tmp = root.join(format!("initializing-{}", new_id()));
        vault::create_directory(&tmp)?;
        drop(Client::initialize(&tmp, key.clone(), false)?);
        sync_dir(&tmp)?;
        fs::rename(&tmp, &dir)?;
        sync_dir(root)?;
    }
    Client::open_sealed(&dir, key.clone(), false)
}

fn field<'a>(cmd: &'a Value, name: &str) -> Result<&'a str> {
    cmd.get(name)
        .and_then(Value::as_str)
        .context("invalid command")
}

fn provision(
    c: &mut Client,
    transport: &HttpTransport,
    relays: &[Relay],
    inv: Option<&Invitation>,
) -> Result<Vec<String>> {
    let mut ids = Vec::new();
    let queues = c.queues()?;
    for relay in relays {
        // A reserved queue already bound over verified TLS can be reused while a Relay is down.
        // use_reservation checks that the saved tokens and generation still match.
        let known = relay.reservation.as_ref().and_then(|q| {
            queues.iter().find(|saved| {
                saved["queue_id"] == q.id
                    && saved["generation"] == q.generation
                    && saved["endpoint"] == relay.endpoint
            })
        });
        let service = match known {
            Some(saved) => field(saved, "service_id")?.to_owned(),
            None => transport.service_id(&relay.endpoint)?,
        };
        if let Some(inv) = inv {
            ensure!(
                inv.body
                    .routes
                    .iter()
                    .any(|r| r.route.endpoint == relay.endpoint && r.route.service_id == service),
                "relay identity mismatch"
            );
        }
        if let Some(q) = &relay.reservation {
            ids.push(c.use_reservation(&service, &relay.endpoint, q)?);
            continue;
        }
        let existing = queues
            .iter()
            .find(|q| q["endpoint"] == relay.endpoint && q["service_id"] == service);
        let id = match existing {
            Some(q) => field(q, "queue_id")?.to_owned(),
            None => c.add_source(&service, &relay.endpoint)?,
        };
        transport.provision(
            &relay.endpoint,
            relay
                .token
                .as_deref()
                .context("missing provisioning token")?,
            &c.queue_request(&id)?,
        )?;
        ids.push(id);
    }
    Ok(ids)
}

fn pilot_ticket(ticket: &Value) -> Result<Vec<Relay>> {
    ensure!(
        ticket["format"] == "spora-ticket-1" && valid_id(field(ticket, "conversation")?),
        "invalid pilot ticket"
    );
    let relays: Vec<Relay> = serde_json::from_value(ticket["relays"].clone())?;
    let endpoints: BTreeSet<_> = relays.iter().map(|r| r.endpoint.as_str()).collect();
    ensure!(
        relays
            .iter()
            .all(|r| r.reservation.is_some() && r.token.is_none())
            && relays.len() == 2
            && endpoints
                == BTreeSet::from([
                    "https://191.217.225.231:19443",
                    "https://64.188.124.160:19443"
                ]),
        "wrong pilot relays"
    );
    Ok(relays)
}

// Format 1: definite-length CBOR, shortest integer widths, UTF-8 map keys
// ordered by byte length then by bytes. Setup contains no floating point fields.
fn setup_binding(value: &Value) -> Result<String> {
    fn encode(e: &mut minicbor::Encoder<Vec<u8>>, v: &Value) -> Result<()> {
        match v {
            Value::Null => {
                e.null()?;
            }
            Value::Bool(x) => {
                e.bool(*x)?;
            }
            Value::String(x) => {
                e.str(x)?;
            }
            Value::Number(x) => {
                if let Some(n) = x.as_u64() {
                    e.u64(n)?;
                } else {
                    e.i64(x.as_i64().context("integer expected")?)?;
                }
            }
            Value::Array(a) => {
                e.array(a.len() as u64)?;
                for x in a {
                    encode(e, x)?;
                }
            }
            Value::Object(m) => {
                let mut keys: Vec<_> = m.keys().collect();
                keys.sort_by_key(|k| (k.len(), k.as_bytes()));
                e.map(keys.len() as u64)?;
                for key in keys {
                    e.str(key)?;
                    encode(e, &m[key])?;
                }
            }
        }
        Ok(())
    }
    let mut encoder = minicbor::Encoder::new(Vec::new());
    encoder.array(2)?.str("spora/setup-binding/v1")?;
    encode(&mut encoder, value)?;
    Ok(format!(
        "cbor1:{}",
        spora_core::digest(&encoder.into_writer())
    ))
}
fn pair(
    c: &mut Client,
    root: &Path,
    key: &[u8; 32],
    cmd: &Value,
    reply_needed: bool,
) -> Result<Value> {
    let setup: Setup = serde_json::from_value(cmd["setup"].clone())?;
    let inv = &setup.invitation;
    ensure!(
        setup.format == "spora-android-1" && valid_id(&setup.conversation),
        "invalid setup"
    );
    ensure!(
        inv.body.recipient_fingerprint == c.device()?.fingerprint(),
        "setup belongs to another device"
    );
    let expected = field(cmd, "expected")?;
    ensure!(
        inv.body.device.fingerprint() == expected,
        "peer fingerprint mismatch"
    );
    ensure!(inv.body.expires_ms > now_ms(), "invitation expired");
    let signed: BTreeSet<_> = inv
        .body
        .routes
        .iter()
        .map(|r| r.route.endpoint.as_str())
        .collect();
    let endpoints: BTreeSet<_> = setup.relays.iter().map(|r| r.endpoint.as_str()).collect();
    ensure!(
        (1..=2).contains(&endpoints.len())
            && endpoints == signed
            && endpoints.len() == setup.relays.len()
            && signed.len() == inv.body.routes.len(),
        "invalid relay list"
    );
    for url in &endpoints {
        ensure!(url.starts_with("https://"), "HTTPS required");
        validate_endpoint(url, true)?;
    }
    let transport = HttpTransport::from_pem(Some(setup.ca_pem.as_bytes()))?;
    let binding = setup_binding(&cmd["setup"])?;
    let bindfile = root.join("setup-id");
    let stored = if bindfile.try_exists()? {
        Some(fs::read_to_string(&bindfile)?)
    } else {
        None
    };
    if let Some(old) = stored.as_deref() {
        let matches = if old.starts_with("cbor1:") {
            old == binding
        } else {
            old == spora_core::digest(&serde_json::to_vec(&cmd["setup"])?)
        };
        ensure!(matches, "another setup is already bound");
    }
    let peer = c.import(inv.clone(), expected, &setup.conversation, now_ms())?;
    if stored.as_deref() != Some(&binding) {
        publish(root, "setup-id", binding.as_bytes())?;
    }
    let ids = provision(c, &transport, &setup.relays, Some(inv))?;
    let reply = c.invite_routes(&setup.conversation, expected, now_ms(), &ids)?;
    let contact = Contact {
        peer,
        ca_pem: setup.ca_pem,
        reply,
        reply_to: reply_needed.then(|| inv.body.invitation_id.clone()),
    };
    let plain = Zeroizing::new(serde_json::to_vec(&contact)?);
    publish(root, "contact", &vault::seal(key, CONTACT, &plain)?)?;
    Ok(json!({"paired":true,"reply_needed":reply_needed}))
}

pub(super) fn execute(root: &Path, key: Zeroizing<[u8; 32]>, cmd: Value) -> Result<Value> {
    let mut client = profile(root, &key)?;
    let op = field(&cmd, "op")?;
    let path = root.join("contact");
    let offer_file = root.join("pilot-offer");
    let ticket_file = root.join("pilot-ticket");
    if op == "identity" {
        let device = client.device()?;
        let paired = path.try_exists()?;
        let reply_needed = if paired {
            let contact: Contact =
                serde_json::from_slice(&vault::unseal(&key, CONTACT, &fs::read(&path)?)?)?;
            contact.reply_to.is_some()
        } else {
            false
        };
        return Ok(
            json!({"device":device,"fingerprint":device.fingerprint(),"paired":paired,
            "active":ticket_file.try_exists()?,"offer_ready":offer_file.try_exists()?,"reply_needed":reply_needed}),
        );
    }
    if matches!(op, "activate" | "offer" | "accept" | "offer-link") {
        ensure!(!path.try_exists()?, "contact already connected");
        let aad = b"spora/pilot-ticket/v1";
        if op == "activate" {
            let ticket = &cmd["ticket"];
            pilot_ticket(ticket)?;
            ensure!(
                ticket["fingerprint"] == client.device()?.fingerprint(),
                "activation belongs to another device"
            );
            if ticket_file.try_exists()? {
                let previous: Value =
                    serde_json::from_slice(&vault::unseal(&key, aad, &fs::read(&ticket_file)?)?)?;
                ensure!(previous == *ticket, "another ticket is already active");
            } else {
                publish(
                    root,
                    "pilot-ticket",
                    &vault::seal(&key, aad, &serde_json::to_vec(ticket)?)?,
                )?;
            }
            return Ok(json!({"active":true}));
        }
        let ticket: Value = serde_json::from_slice(&vault::unseal(
            &key,
            aad,
            &fs::read(ticket_file).context("open your activation link first")?,
        )?)?;
        let relays = pilot_ticket(&ticket)?;
        let ca = include_str!("../android/pilot-ca.pem");
        let conversation = field(&ticket, "conversation")?;
        // A saved offer has already committed its prekeys and queue bindings.
        // Sharing it again can be done without reaching a Relay.
        let saved_offer: Option<Invitation> = if offer_file.try_exists()? {
            Some(serde_json::from_slice(&vault::unseal(
                &key,
                PILOT_OFFER,
                &fs::read(&offer_file)?,
            )?)?)
        } else {
            None
        };
        if op == "offer-link" {
            let saved = saved_offer.context("create an invitation first")?;
            ensure!(saved.body.expires_ms > now_ms(), "invitation expired");
            return Ok(contact_packet(conversation, saved));
        }
        let expected = field(&cmd, "expected")?;
        ensure!(
            expected.len() == 64
                && expected.bytes().all(|b| b.is_ascii_hexdigit())
                && expected != client.device()?.fingerprint(),
            "invalid peer fingerprint"
        );
        if let Some(offer) = &saved_offer {
            ensure!(
                offer.body.recipient_fingerprint == expected,
                "peer fingerprint mismatch"
            );
        }
        if op == "offer" {
            if let Some(saved) = saved_offer {
                ensure!(saved.body.expires_ms > now_ms(), "invitation expired");
                return Ok(contact_packet(conversation, saved));
            }
            let ids = provision(
                &mut client,
                &HttpTransport::from_pem(Some(ca.as_bytes()))?,
                &relays,
                None,
            )?;
            let invitation = client.invite_routes(conversation, expected, now_ms(), &ids)?;
            ensure!(invitation.body.expires_ms > now_ms(), "invitation expired");
            let plain = Zeroizing::new(serde_json::to_vec(&invitation)?);
            publish(
                root,
                "pilot-offer",
                &vault::seal(&key, PILOT_OFFER, &plain)?,
            )?;
            return Ok(contact_packet(conversation, invitation));
        }
        ensure!(
            cmd["packet"]["format"] == "spora-contact-1"
                && cmd["packet"]["conversation"] == conversation,
            "wrong conversation"
        );
        let setup = json!({"format":"spora-android-1","conversation":conversation,"ca_pem":ca,"relays":ticket["relays"],"invitation":cmd["packet"]["invitation"]});
        return pair(
            &mut client,
            root,
            &key,
            &json!({"setup":setup,"expected":expected}),
            needs_reply(&cmd["packet"], saved_offer.as_ref()),
        );
    }
    if op == "contact-link" {
        let bytes = vault::unseal(&key, CONTACT, &fs::read(&path)?)?;
        let contact: Contact = serde_json::from_slice(&bytes)?;
        let ticket: Value = serde_json::from_slice(&vault::unseal(
            &key,
            b"spora/pilot-ticket/v1",
            &fs::read(root.join("pilot-ticket"))?,
        )?)?;
        ensure!(
            contact.reply.body.expires_ms > now_ms(),
            "invitation expired"
        );
        let mut packet = contact_packet(field(&ticket, "conversation")?, contact.reply);
        if let Some(reply_to) = contact.reply_to {
            packet["reply_to"] = json!(reply_to);
        }
        return Ok(packet);
    }
    if op == "pair" {
        ensure!(!path.try_exists()?, "contact already connected");
        return pair(&mut client, root, &key, &cmd, false);
    }
    let bytes = vault::unseal(
        &key,
        CONTACT,
        &fs::read(path).context("connect a contact first")?,
    )?;
    let contact: Contact = serde_json::from_slice(&bytes)?;
    match op {
        "reply" => Ok(serde_json::to_value(contact.reply)?),
        "draft" => Ok(json!({"draft": client.mobile_draft()?})),
        "save-draft" => {
            client.save_mobile_draft(field(&cmd, "request")?, field(&cmd, "text")?)?;
            Ok(json!({}))
        }
        "send" => Ok(
            json!({"id":client.send(field(&cmd,"request")?, &[contact.peer],field(&cmd,"text")?,now_ms())?}),
        ),
        "diagnostics" => {
            let s = client.status()?;
            Ok(
                json!({"schema":1,"pending_outbox":s.pending_outbox,"pending_receipts":s.pending_receipts,"attention_required":s.attention_required,"quarantined":s.quarantined}),
            )
        }
        "sync" | "timeline" | "retry" => {
            if op == "retry" {
                client.retry_attention()?;
            }
            if op != "timeline" {
                client.tick(&HttpTransport::from_pem(Some(contact.ca_pem.as_bytes()))?)?;
            }
            Ok(
                json!({"messages":client.timeline(&contact.peer,now_ms())?,"attention":client.status()?.attention_required}),
            )
        }
        _ => bail!("unknown Android operation"),
    }
}

fn contact_packet(conversation: &str, invitation: Invitation) -> Value {
    json!({"format":"spora-contact-1","conversation":conversation,"invitation":invitation})
}

fn needs_reply(packet: &Value, offer: Option<&Invitation>) -> bool {
    // The marker only controls the onboarding screen. The signed invitation,
    // recipient and independently verified fingerprint are checked by pair().
    !offer.is_some_and(|saved| packet["reply_to"] == saved.body.invitation_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn setup_binding_uses_versioned_cbor() {
        // Definite array, domain text, then a map in length-first order.
        let mut bytes = vec![0x82, 0x76];
        bytes.extend_from_slice(b"spora/setup-binding/v1");
        bytes.extend_from_slice(&[0xa2, 0x61, b'z', 0x18, 0x18, 0x62, b'a', b'a', 0xf5]);
        let value = json!({"aa":true,"z":24});
        assert_eq!(
            setup_binding(&value).unwrap(),
            format!("cbor1:{}", spora_core::digest(&bytes))
        );
        assert_ne!(
            setup_binding(&value).unwrap(),
            setup_binding(&json!({"aa":false,"z":24})).unwrap()
        );
    }
    #[test]
    fn mobile_identity_reopens_only_with_original_key() {
        let root = tempfile::tempdir().unwrap();
        let key = Zeroizing::new(vault::random());
        let identity = || json!({"op":"identity"});
        let first = execute(root.path(), key.clone(), identity()).unwrap();
        assert_eq!(first["paired"], false);
        assert!(execute(root.path(), Zeroizing::new(vault::random()), identity()).is_err());
        assert_eq!(execute(root.path(), key, identity()).unwrap(), first);
    }

    #[test]
    fn pilot_pair_recovers_both_offers_after_reopening_without_network() -> Result<()> {
        let alice_root = tempfile::tempdir()?;
        let bob_root = tempfile::tempdir()?;
        let key = Zeroizing::new(vault::random());
        let bob_key = Zeroizing::new(vault::random());
        let alice = |cmd| execute(alice_root.path(), key.clone(), cmd);
        let bob = |cmd| execute(bob_root.path(), bob_key.clone(), cmd);
        let identity = || alice(json!({"op":"identity"}));
        let first = identity()?;
        assert_eq!(first["active"], false);
        assert_eq!(first["offer_ready"], false);

        let conversation = new_id();
        let tickets = |fingerprint: &str| {
            let relays = ["https://191.217.225.231:19443", "https://64.188.124.160:19443"]
                .map(|endpoint| json!({"endpoint":endpoint,"reservation":{
                    "id":new_id(),"generation":new_id(),"read":spora_core::secret(),
                    "write":spora_core::secret(),"admin_hash":spora_core::digest(&vault::random::<32>())
                }}));
            json!({"format":"spora-ticket-1","conversation":conversation,"fingerprint":fingerprint,"relays":relays})
        };
        let af = field(&first, "fingerprint")?;
        let bob_identity = bob(json!({"op":"identity"}))?;
        let bf = field(&bob_identity, "fingerprint")?;
        let alice_ticket = tickets(af);
        let bob_ticket = tickets(bf);
        assert!(alice(json!({"op":"activate","ticket":bob_ticket})).is_err());
        assert_eq!(identity()?["active"], false);
        alice(json!({"op":"activate","ticket":alice_ticket}))?;
        bob(json!({"op":"activate","ticket":bob_ticket}))?;
        assert_eq!(identity()?["active"], true);

        // Seed each profile with the queue bindings obtained from the two Relays.
        let services = [new_id(), new_id()];
        for (root, key, ticket) in [
            (&alice_root, &key, &alice_ticket),
            (&bob_root, &bob_key, &bob_ticket),
        ] {
            let mut client = profile(root.path(), key)?;
            for (relay, service) in pilot_ticket(ticket)?.iter().zip(&services) {
                client.use_reservation(
                    service,
                    &relay.endpoint,
                    relay.reservation.as_ref().unwrap(),
                )?;
            }
        }

        let offer = alice(json!({"op":"offer","expected":bf}))?;
        bob(json!({"op":"offer","expected":af}))?;
        assert_eq!(identity()?["offer_ready"], true);
        assert_eq!(alice(json!({"op":"offer-link"}))?, offer);
        assert_eq!(alice(json!({"op":"offer","expected":bf}))?, offer);
        assert!(alice(json!({"op":"offer","expected":"2".repeat(64)})).is_err());
        assert!(bob(json!({"op":"accept","expected":"2".repeat(64),"packet":offer})).is_err());
        assert_eq!(
            bob(json!({"op":"accept","expected":af,"packet":offer}))?["reply_needed"],
            true
        );
        assert_eq!(bob(json!({"op":"identity"}))?["reply_needed"], true);
        let reply = bob(json!({"op":"contact-link"}))?;
        assert_eq!(
            reply["reply_to"],
            offer["invitation"]["body"]["invitation_id"]
        );
        assert_eq!(
            alice(json!({"op":"accept","expected":bf,"packet":reply}))?["reply_needed"],
            false
        );
        let request = new_id();
        alice(json!({"op":"save-draft","request":request,"text":"Pilot hello"}))?;
        assert_eq!(
            alice(json!({"op":"draft"}))?["draft"]["text"],
            "Pilot hello"
        );
        let sent = alice(json!({"op":"send","request":request,"text":"Pilot hello"}))?;
        alice(json!({"op":"save-draft","request":request,"text":"Pilot hello"}))?;
        assert_eq!(alice(json!({"op":"draft"}))?["draft"], Value::Null);
        alice(json!({"op":"save-draft","request":new_id(),"text":"Second message"}))?;
        assert_eq!(
            alice(json!({"op":"send","request":request,"text":"Pilot hello"}))?,
            sent
        );
        assert_eq!(
            alice(json!({"op":"draft"}))?["draft"]["text"],
            "Second message"
        );
        assert_eq!(
            alice(json!({"op":"timeline"}))?["messages"][0]["stage"],
            "queued"
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires two authorized internet pilot relays and provisioning credentials"]
    fn pilot_internet_pair() -> Result<()> {
        let d = tempfile::tempdir()?;
        let a = d.path().join("a");
        let b = d.path().join("b");
        fs::create_dir(&a)?;
        fs::create_dir(&b)?;
        let ka = Zeroizing::new(vault::random());
        let kb = Zeroizing::new(vault::random());
        let alice = |cmd| execute(&a, ka.clone(), cmd);
        let bob = |cmd| execute(&b, kb.clone(), cmd);
        let af = alice(json!({"op":"identity"}))?["fingerprint"]
            .as_str()
            .unwrap()
            .to_string();
        let bf = bob(json!({"op":"identity"}))?["fingerprint"]
            .as_str()
            .unwrap()
            .to_string();
        let dir = d.path().join("tickets");
        let operator = |args: &[&str]| -> Result<()> {
            let status = std::process::Command::new(std::env::var("SPORA_PILOT_PYTHON")?)
                .arg("-B")
                .arg("scripts/pilot_test_tickets.py")
                .arg(std::env::var("SPORA_PILOT_BENCH")?)
                .arg(&dir)
                .args(args)
                .status()?;
            ensure!(status.success(), "operator command failed");
            Ok(())
        };
        operator(&[&af, &bf])?;
        let ticket = |name: &str| -> Result<Value> {
            Ok(serde_json::from_slice(&fs::read(dir.join(name))?)?)
        };
        let at = ticket("test-1.json")?;
        let bt = ticket("test-2.json")?;
        assert!(alice(json!({"op":"activate","ticket":bt})).is_err());
        alice(json!({"op":"activate","ticket":at}))?;
        bob(json!({"op":"activate","ticket":bt}))?;
        let offer = alice(json!({"op":"offer","expected":bf}))?;
        assert_eq!(alice(json!({"op":"offer-link"}))?, offer);
        let accepted = bob(json!({"op":"accept","expected":af,"packet":offer}))?;
        assert_eq!(accepted["reply_needed"], true);
        assert_eq!(bob(json!({"op":"identity"}))?["reply_needed"], true);
        let reply = bob(json!({"op":"contact-link"}))?;
        let accepted = alice(json!({"op":"accept","expected":bf,"packet":reply}))?;
        assert_eq!(accepted["reply_needed"], false);
        for (send, recv) in [
            (
                &alice as &dyn Fn(Value) -> Result<Value>,
                &bob as &dyn Fn(Value) -> Result<Value>,
            ),
            (&bob, &alice),
        ] {
            let id =
                send(json!({"op":"send","request":new_id(),"text":"Pilot internet QA"}))?["id"]
                    .clone();
            send(json!({"op":"sync"}))?;
            let inbox = recv(json!({"op":"sync"}))?;
            assert_eq!(
                inbox["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|r| r["id"] == id)
                    .count(),
                1
            );
            let result = send(json!({"op":"sync"}))?;
            let row = result["messages"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == id)
                .unwrap();
            assert_eq!(row["stage"], "device_processed");
            assert_eq!(row["stored"], 2);
        }
        operator(&["revoke"])?;
        Ok(())
    }
}
