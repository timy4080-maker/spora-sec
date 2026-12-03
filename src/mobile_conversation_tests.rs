use super::*;
use spora_core::{MessagePage, MessagePut, Route, Source, StorageReceipt, Transport};
use spora_relay::{Config, Limits, Store};
use std::{cell::RefCell, path::PathBuf};

struct Relays(Vec<(Config, RefCell<Store>)>);

impl Relays {
    fn new(root: &Path) -> Result<Self> {
        let mut relays = Vec::new();
        for i in 0..2 {
            let dir = root.join(format!("relay-{i}"));
            let config = Store::initialize(&dir, Limits::default(), true)?;
            let mut store = Store::open(&dir)?;
            store.ready(now_ms())?;
            relays.push((config, RefCell::new(store)));
        }
        Ok(Self(relays))
    }

    fn store(&self, service: &str) -> &RefCell<Store> {
        &self
            .0
            .iter()
            .find(|(cfg, _)| cfg.service_id == service)
            .unwrap()
            .1
    }

    fn endpoint(&self, endpoint: &str) -> &(Config, RefCell<Store>) {
        &self.0[PILOT_ENDPOINTS
            .iter()
            .position(|candidate| *candidate == endpoint)
            .unwrap()]
    }
}

impl Transport for Relays {
    fn put(
        &self,
        route: &Route,
        id: &str,
        message: &MessagePut,
        now: i64,
    ) -> spora_core::Result<StorageReceipt> {
        self.store(&route.service_id)
            .borrow_mut()
            .put(&route.queue_id, id, &route.write_token, message, now)
            .map(|(_, delivery)| delivery.receipt)
            .map_err(|_| spora_core::Error::Transport)
    }

    fn fetch(
        &self,
        source: &Source,
        after: u64,
        limit: usize,
        now: i64,
    ) -> spora_core::Result<MessagePage> {
        self.store(&source.service_id)
            .borrow_mut()
            .fetch(
                &source.queue_id,
                &source.generation,
                &source.read_token,
                after,
                limit,
                now,
            )
            .map_err(|_| spora_core::Error::Transport)
    }

    fn consume(&self, source: &Source, id: &str, now: i64) -> spora_core::Result<()> {
        self.store(&source.service_id)
            .borrow_mut()
            .consume(
                &source.queue_id,
                &source.generation,
                id,
                &source.read_token,
                now,
            )
            .map_err(|_| spora_core::Error::Transport)
    }
}

struct Phone {
    root: PathBuf,
    key: Zeroizing<[u8; 32]>,
    id: String,
    fingerprint: String,
    ticket: Value,
}

impl Phone {
    fn new(root: PathBuf, relays: &Relays, conversation: &str) -> Result<Self> {
        fs::create_dir(&root)?;
        let key = Zeroizing::new(vault::random());
        let mut client = profile(&root, &key)?;
        let device = client.device()?;
        let mut reservations = Vec::new();
        for (endpoint, (cfg, store)) in PILOT_ENDPOINTS.iter().zip(&relays.0) {
            let value = json!({"id":new_id(),"generation":new_id(),"read":spora_core::secret(),
                "write":spora_core::secret(),"admin_hash":spora_core::digest(&vault::random::<32>())});
            let queue = client.use_reservation(
                &cfg.service_id,
                endpoint,
                &serde_json::from_value(value.clone())?,
            )?;
            store.borrow_mut().provision(
                &cfg.provisioning_token,
                &client.queue_request(&queue)?,
                now_ms(),
            )?;
            reservations.push(json!({"endpoint":endpoint,"reservation":value}));
        }
        let fingerprint = device.fingerprint();
        let ticket = json!({"format":"spora-ticket-1","conversation":conversation,"fingerprint":fingerprint,"relays":reservations});
        Ok(Self {
            root,
            key,
            id: device.id,
            fingerprint,
            ticket,
        })
    }

    fn call(&self, cmd: Value) -> Result<Value> {
        execute(&self.root, self.key.clone(), cmd)
    }
    fn tick(&self, relays: &Relays) -> Result<()> {
        profile(&self.root, &self.key)?.tick(relays)
    }

    fn connect(&self, peer: &Self) -> Result<()> {
        let offer = self.call(json!({"op":"peer-offer","expected":peer.fingerprint}))?;
        let mut tampered = offer.clone();
        tampered["access"] = json!({});
        assert!(
            peer.call(json!({"op":"peer-accept","expected":self.fingerprint,"packet":tampered}))
                .is_err()
        );
        let accepted =
            peer.call(json!({"op":"peer-accept","expected":self.fingerprint,"packet":offer}))?;
        let result = self.call(
            json!({"op":"peer-accept","expected":peer.fingerprint,"packet":accepted["reply"]}),
        )?;
        assert_eq!(result["chat"], peer.id);
        Ok(())
    }

    fn timeline(&self, id: &str) -> Result<Value> {
        Ok(self.call(json!({"op":"timeline","chat":id}))?["messages"].clone())
    }
}

#[test]
fn migrated_contact_new_contacts_and_group_exchange() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let relays = Relays::new(dir.path())?;
    let old = new_id();
    let a = Phone::new(dir.path().join("a"), &relays, &old)?;
    let b = Phone::new(dir.path().join("b"), &relays, &old)?;
    let c = Phone::new(dir.path().join("c"), &relays, &old)?;
    for phone in [&a, &b] {
        phone.call(json!({"op":"activate","ticket":phone.ticket}))?;
    }
    let offer = a.call(json!({"op":"offer","expected":b.fingerprint}))?;
    b.call(json!({"op":"accept","expected":a.fingerprint,"packet":offer}))?;
    let reply = b.call(json!({"op":"contact-link"}))?;
    a.call(json!({"op":"accept","expected":b.fingerprint,"packet":reply}))?;
    a.call(json!({"op":"send","request":new_id(),"text":"Existing chat"}))?;
    a.call(json!({"op":"save-draft","request":new_id(),"text":"Existing draft"}))?;
    assert_eq!(a.call(json!({"op":"chats"}))?["chats"][0]["id"], b.id);
    assert_eq!(
        a.call(json!({"op":"draft","chat":b.id}))?["draft"]["text"],
        "Existing draft"
    );

    let codes =
        PILOT_ENDPOINTS.map(|endpoint| json!({"endpoint":endpoint,"token":spora_core::secret()}));
    let access = json!({"format":"spora-access-2","relays":codes});
    let pool = json!({"format":"spora-access-pool-2","codes":[access]});
    assert_eq!(
        a.call(json!({"op":"access-pool","packet":pool}))?["available"],
        1
    );
    let sponsor = json!({"op":"peer-offer","expected":c.fingerprint,"sponsor":true});
    let sponsored = a.call(sponsor.clone())?;
    let repeat = a.call(sponsor)?;
    assert_eq!(sponsored["conversation"], repeat["conversation"]);
    assert_eq!(sponsored["access"], repeat["access"]);
    assert_eq!(
        a.call(json!({"op":"access-pool","packet":pool}))?["available"],
        0
    );
    assert!(
        a.call(json!({"op":"peer-offer","expected":b.fingerprint,"sponsor":true}))
            .is_err()
    );
    let accepted =
        c.call(json!({"op":"peer-accept","expected":a.fingerprint,"packet":sponsored}))?;
    a.call(json!({"op":"peer-accept","expected":c.fingerprint,"packet":accepted["reply"]}))?;
    b.connect(&c)?;
    assert_eq!(
        a.call(json!({"op":"chats"}))?["chats"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(a.timeline(&c.id)?.as_array().unwrap().is_empty());
    assert_eq!(
        a.call(json!({"op":"draft","chat":c.id}))?["draft"],
        Value::Null
    );
    a.call(json!({"op":"save-draft","chat":c.id,"request":new_id(),"text":"Separate draft"}))?;

    let packet =
        a.call(json!({"op":"group-create","title":"Three friends","members":[b.id,c.id]}))?;
    let group = field(&packet["group"], "id")?;
    let mut tampered = packet.clone();
    tampered["group"]["title"] = json!("Spoofed group");
    assert!(
        b.call(json!({"op":"group-accept","packet":tampered}))
            .is_err()
    );
    for phone in [&b, &c] {
        phone.call(json!({"op":"group-accept","packet":packet}))?;
    }
    a.call(json!({"op":"send","chat":group,"request":new_id(),"text":"Group hello"}))?;
    for phone in [&a, &b, &c, &a] {
        phone.tick(&relays)?;
    }
    assert_eq!(a.timeline(group)?[0]["processed"], 2);
    assert_eq!(a.timeline(group)?[0]["stage"], "device_processed");
    for phone in [&b, &c] {
        let received = phone.timeline(group)?;
        assert_eq!(received.as_array().unwrap().len(), 1);
        assert_eq!(received[0]["text"], "Group hello");
        assert_eq!(received[0]["sender"], a.id);
    }
    b.call(json!({"op":"send","chat":group,"request":new_id(),"text":"Group reply"}))?;
    for phone in [&b, &a, &c, &b] {
        phone.tick(&relays)?;
    }
    assert_eq!(a.timeline(group)?[1]["text"], "Group reply");
    assert_eq!(c.timeline(group)?[1]["text"], "Group reply");
    assert_eq!(a.timeline(&b.id)?[0]["text"], "Existing chat");
    assert_eq!(a.timeline(&b.id)?.as_array().unwrap().len(), 1);
    assert_eq!(
        a.call(json!({"op":"draft","chat":c.id}))?["draft"]["text"],
        "Separate draft"
    );
    Ok(())
}

#[test]
fn fresh_phone_resumes_enrollment_with_one_queue_per_relay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let relays = Relays::new(dir.path())?;
    let root = dir.path().join("fresh-phone");
    fs::create_dir(&root)?;
    let key = Zeroizing::new(vault::random());
    let mut codes = Vec::new();
    for (index, endpoint) in PILOT_ENDPOINTS.iter().enumerate() {
        let token_file = dir.path().join(format!("grant-{index}"));
        relays
            .endpoint(endpoint)
            .1
            .borrow_mut()
            .add_principal(1, &token_file)?;
        let token: Value = serde_json::from_slice(&fs::read(&token_file)?)?;
        codes.push(json!({"endpoint":endpoint,"token":token["provisioning_token"]}));
    }
    let access = json!({"format":"spora-access-2","relays":codes});
    let attempt = |client: &mut Client, fail_second: bool| {
        enroll_with(client, &root, &key, &access, |client, grants| {
            provision_with(
                client,
                grants,
                None,
                |endpoint| Ok(relays.endpoint(endpoint).0.service_id.clone()),
                |endpoint, token, queue| {
                    if endpoint == PILOT_ENDPOINTS[1] && fail_second {
                        bail!("simulated Relay outage");
                    }
                    relays
                        .endpoint(endpoint)
                        .1
                        .borrow_mut()
                        .provision(token, queue, now_ms())?;
                    Ok(())
                },
            )?;
            Ok(())
        })
    };
    let mut client = profile(&root, &key)?;
    assert!(attempt(&mut client, true).is_err());
    assert!(!root.join("enrollment-ready").exists());
    let before = pilot_sources(&client)?;
    drop(client);
    let mut client = profile(&root, &key)?;
    attempt(&mut client, false)?;
    assert!(root.join("enrollment-ready").exists());
    assert_eq!(pilot_sources(&client)?, before);
    assert_eq!(before.len(), 2);
    for (endpoint, queue) in PILOT_ENDPOINTS.iter().zip(&before) {
        let (_, relay) = relays.endpoint(endpoint);
        let mut second = client.queue_request(queue)?;
        second.queue_id = new_id();
        let token = codes
            .iter()
            .find(|code| code["endpoint"] == *endpoint)
            .unwrap()["token"]
            .as_str()
            .unwrap();
        assert!(
            relay
                .borrow_mut()
                .provision(token, &second, now_ms())
                .is_err()
        );
    }
    Ok(())
}
