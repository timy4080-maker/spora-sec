#[cfg(any(target_os = "android", test))]
use crate::{model::State, vault};
#[cfg(any(target_os = "android", test))]
use anyhow::{Context, Result, ensure};
#[cfg(any(target_os = "android", test))]
use libsignal_protocol::{IdentityKey, IdentityKeyPair};
use serde::{Deserialize, Serialize};
#[cfg(any(target_os = "android", test))]
use spora_core::{new_id, valid_id};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Group {
    pub id: String,
    pub title: String,
    pub owner: String,
    pub members: BTreeSet<String>,
    pub signature: Vec<u8>,
}

#[cfg(any(target_os = "android", test))]
impl Group {
    fn signed_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "spora/group/v1",
            &self.id,
            &self.title,
            &self.owner,
            &self.members,
        ))?)
    }
}

#[cfg(any(target_os = "android", test))]
impl State {
    pub(crate) fn create_group(
        &mut self,
        title: &str,
        members: &BTreeSet<String>,
    ) -> Result<Group> {
        ensure!(
            members.len() < 9 && !members.contains(&self.device.id),
            "invalid group members"
        );
        let mut group = Group {
            id: new_id(),
            title: title.trim().into(),
            owner: self.device.id.clone(),
            members: members.clone(),
            signature: Vec::new(),
        };
        group.members.insert(self.device.id.clone());
        let identity = IdentityKeyPair::try_from(self.crypto.identity.pair.as_slice())?;
        group.signature = identity
            .private_key()
            .calculate_signature(&group.signed_bytes()?, &mut vault::os_rng())?
            .to_vec();
        self.add_group(&group)?;
        Ok(group)
    }

    pub(crate) fn add_group(&mut self, group: &Group) -> Result<()> {
        ensure!(
            valid_id(&group.id)
                && !group.title.trim().is_empty()
                && group.title.len() <= 120
                && group.signature.len() == 64
                && (3..=9).contains(&group.members.len())
                && group.members.contains(&self.device.id)
                && group.members.contains(&group.owner),
            "invalid group invitation"
        );
        ensure!(
            group
                .members
                .iter()
                .all(|id| id == &self.device.id || self.peers.contains_key(id)),
            "connect all group contacts first"
        );
        ensure!(
            !self
                .peers
                .values()
                .any(|peer| peer.conversation == group.id),
            "group ID conflicts with a direct chat"
        );
        ensure!(
            group.id != self.device.id && !self.peers.contains_key(&group.id),
            "group ID conflicts with a device"
        );
        let owner = if group.owner == self.device.id {
            &self.device
        } else {
            &self
                .peers
                .get(&group.owner)
                .context("unknown group owner")?
                .invitation
                .body
                .device
        };
        ensure!(
            IdentityKey::decode(&owner.identity)?
                .public_key()
                .verify_signature(&group.signed_bytes()?, &group.signature),
            "invalid group signature"
        );
        if let Some(existing) = self.groups.get(&group.id) {
            ensure!(existing == group, "group membership is immutable");
        } else {
            self.groups.insert(group.id.clone(), group.clone());
        }
        Ok(())
    }
}
