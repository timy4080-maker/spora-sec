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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Relay {
    endpoint: String,
    token: String,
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

fn pair(c: &mut Client, root: &Path, key: &[u8; 32], cmd: &Value) -> Result<Value> {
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
    let binding = spora_core::digest(&serde_json::to_vec(&cmd["setup"])?);
    let bindfile = root.join("setup-id");
    if bindfile.try_exists()? {
        ensure!(
            fs::read_to_string(&bindfile)? == binding,
            "another setup is already bound"
        );
    }
    let peer = c.import(inv.clone(), expected, &setup.conversation, now_ms())?;
    if !bindfile.try_exists()? {
        publish(root, "setup-id", binding.as_bytes())?;
    }
    let mut ids = Vec::new();
    for relay in setup.relays {
        let service = transport.service_id(&relay.endpoint)?;
        ensure!(
            inv.body
                .routes
                .iter()
                .any(|r| r.route.endpoint == relay.endpoint && r.route.service_id == service),
            "relay identity mismatch"
        );
        let queues = c.queues()?;
        let existing = queues
            .iter()
            .find(|q| q["endpoint"] == relay.endpoint && q["service_id"] == service);
        let id = match existing {
            Some(q) => field(q, "queue_id")?.to_owned(),
            None => c.add_source(&service, &relay.endpoint)?,
        };
        transport.provision(&relay.endpoint, &relay.token, &c.queue_request(&id)?)?;
        ids.push(id);
    }
    let reply = c.invite_routes(&setup.conversation, expected, now_ms(), &ids)?;
    let contact = Contact {
        peer,
        ca_pem: setup.ca_pem,
        reply,
    };
    let plain = Zeroizing::new(serde_json::to_vec(&contact)?);
    publish(root, "contact", &vault::seal(key, CONTACT, &plain)?)?;
    Ok(json!({ "paired":true }))
}

pub(super) fn execute(root: &Path, key: Zeroizing<[u8; 32]>, cmd: Value) -> Result<Value> {
    let mut client = profile(root, &key)?;
    let op = field(&cmd, "op")?;
    let path = root.join("contact");
    if op == "identity" {
        let device = client.device()?;
        return Ok(
            json!({"device":device,"fingerprint":device.fingerprint(),"paired":path.try_exists()?}),
        );
    }
    if op == "pair" {
        ensure!(!path.try_exists()?, "contact already connected");
        return pair(&mut client, root, &key, &cmd);
    }
    let bytes = vault::unseal(
        &key,
        CONTACT,
        &fs::read(path).context("connect a contact first")?,
    )?;
    let contact: Contact = serde_json::from_slice(&bytes)?;
    match op {
        "reply" => Ok(serde_json::to_value(contact.reply)?),
        "send" => Ok(
            json!({"id":client.send(field(&cmd,"request")?, &[contact.peer],field(&cmd,"text")?,now_ms())?}),
        ),
        "sync" | "timeline" => {
            if op == "sync" {
                client.tick(&HttpTransport::from_pem(Some(contact.ca_pem.as_bytes()))?)?;
            }
            Ok(json!({"messages":client.timeline(&contact.peer,now_ms())?}))
        }
        _ => bail!("unknown Android operation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
