//! Two-sided route agreement, scoped to allocation epochs and room membership.
use super::relay_manager::{Id, Member, RelayManager};

#[derive(Default)]
pub struct PairRoute {
	pub generation: u64,
	choices: [u8; 2],
	pub committed: u8,
	pub committed_generation: u64,
}
impl RelayManager {
	pub fn select_route(&mut self, source: Id, target: Member, generation: u64, route: u8) -> Result<(), u8> {
		if !(1..=2).contains(&route) || generation == 0 {
			return Err(4);
		}
		self.expire();
		let a = self.allocations.get(&source).ok_or(2)?.clone();
		let b = self
			.allocations
			.values()
			.find(|b| b.id != a.id && b.title == a.title && b.room == a.room && b.member == target)
			.ok_or(1)?
			.clone();
		if route == 2 && (!a.bound || !b.bound) {
			return Err(3);
		}
		let (key, side) = if a.id < b.id { ((a.id, b.id), 0) } else { ((b.id, a.id), 1) };
		if self.pairs.len() >= 16384 && !self.pairs.contains_key(&key) {
			return Err(5);
		}
		let pair = self.pairs.entry(key).or_insert_with(|| PairRoute { generation: 1, ..Default::default() });
		let advancing = generation == pair.generation.saturating_add(1) && pair.committed != 0;
		if advancing {
			pair.generation = generation;
			pair.choices = [0, 0];
		}
		if generation != pair.generation {
			let current = pair.generation;
			self.route_notice(a.id, b.id, current, 0);
			return Err(4);
		}
		if pair.choices[1 - side] != 0 && pair.choices[1 - side] != route {
			pair.generation = pair.generation.checked_add(1).ok_or(4)?;
			pair.choices = [0, 0];
			let generation = pair.generation;
			self.route_notice(a.id, b.id, generation, 0);
			return Err(4);
		}
		pair.choices[side] = route;
		if pair.choices == [route, route] {
			pair.committed = route;
			pair.committed_generation = generation;
			self.route_notice(a.id, b.id, generation, route);
		} else if advancing {
			self.route_notice(a.id, b.id, generation, 0);
		}
		Ok(())
	}
	pub fn relay_data_allowed(&self, a: Id, b: Id, generation: u64, payload: &[u8]) -> bool {
		if payload.len() == 45 && payload.starts_with(b"TBP1") {
			return generation == 0;
		}
		let key = if a < b { (a, b) } else { (b, a) };
		self.pairs.get(&key).map_or(generation == 1, |p| p.committed == 2 && p.committed_generation == generation)
	}
	fn route_notice(&self, a: Id, b: Id, generation: u64, route: u8) {
		for (own, peer) in [(a, b), (b, a)] {
			let (Some(own), Some(peer)) = (self.allocations.get(&own), self.allocations.get(&peer)) else {
				continue;
			};
			if let Some(channel) = self.channels.get(&own.login) {
				let mut body = Vec::new();
				body.extend(own.id);
				body.extend(own.epoch);
				peer.member.encode(&mut body);
				body.extend(generation.to_le_bytes());
				body.push(route);
				let mut packet = vec![2];
				packet.extend(0x7001u16.to_le_bytes());
				packet.extend((15 + body.len() as u32).to_le_bytes());
				packet.extend(0u64.to_le_bytes());
				packet.extend(body);
				let _ = channel.try_send(packet);
			}
		}
	}
}
#[cfg(test)]
mod tests {
	use super::*;
	#[test]
	fn direct_agreement_does_not_require_relay_reachability() {
		let mut m = RelayManager::default();
		let title = *b"NPUB30154_00";
		let a = m.allocate(1, 1, title, 1, Member { id: 1, generation: 1 }).unwrap();
		let b = m.allocate(2, 2, title, 1, Member { id: 2, generation: 2 }).unwrap();
		let (tx, mut rx) = tokio::sync::mpsc::channel(8);
		m.channels.insert(1, tx);
		m.notify_ready(a.id);
		assert_eq!(rx.try_recv().unwrap()[1..3], 0x7000u16.to_le_bytes());
		assert!(m.select_route(a.id, b.member, 1, 1).is_ok());
		assert!(m.select_route(b.id, a.member, 1, 1).is_ok());
		assert_eq!(rx.try_recv().unwrap()[65], 1);
		assert!(!m.relay_data_allowed(a.id, b.id, 1, b"payload"));
		assert_eq!(m.select_route(a.id, b.member, 2, 2), Err(3));
	}

	#[test]
	fn agreement_conflict_recovery_and_membership() {
		let mut m = RelayManager::default();
		let title = *b"NPUB30154_00";
		let a = m.allocate(1, 1, title, 1, Member { id: 1, generation: 1 }).unwrap();
		let b = m.allocate(2, 2, title, 1, Member { id: 2, generation: 2 }).unwrap();
		let c = m.allocate(3, 3, title, 2, Member { id: 3, generation: 3 }).unwrap();
		let (tx, mut rx) = tokio::sync::mpsc::channel(16);
		m.channels.insert(a.login, tx);
		assert_eq!(m.select_route(a.id, c.member, 1, 1), Err(1));
		assert_eq!(m.select_route(a.id, b.member, 1, 2), Err(3));
		assert!(m.select_route(a.id, b.member, 1, 1).is_ok());
		assert!(rx.try_recv().is_err());
		for id in [a.id, b.id] {
			m.allocations.get_mut(&id).unwrap().bound = true;
		}
		assert_eq!(m.select_route(b.id, a.member, 1, 2), Err(4));
		let notice = rx.try_recv().unwrap();
		assert_eq!(notice.len(), 66);
		assert_eq!(notice[65], 0);
		assert!(m.select_route(a.id, b.member, 2, 2).is_ok());
		assert!(rx.try_recv().is_err());
		assert!(m.select_route(b.id, a.member, 2, 2).is_ok());
		assert_eq!(rx.try_recv().unwrap()[65], 2);
		assert!(m.relay_data_allowed(a.id, b.id, 2, b"payload"));
		assert!(!m.relay_data_allowed(a.id, b.id, 1, b"payload"));
		let mut control = vec![0; 45];
		control[..4].copy_from_slice(b"TBP1");
		assert!(m.relay_data_allowed(a.id, b.id, 0, &control));
		assert!(!m.relay_data_allowed(a.id, b.id, 1, &control));
		assert_eq!(m.select_route(a.id, b.member, 1, 1), Err(4));
		assert_eq!(rx.try_recv().unwrap()[65], 0);
		assert!(m.select_route(a.id, b.member, 3, 1).is_ok());
		assert_eq!(rx.try_recv().unwrap()[65], 0);
		assert!(m.select_route(b.id, a.member, 3, 1).is_ok());
		assert_eq!(rx.try_recv().unwrap()[65], 1);
		assert!(!m.relay_data_allowed(a.id, b.id, 2, b"payload"));
		m.revoke_member(&title, 1, 2);
		assert!(m.pairs.is_empty());
	}
}
